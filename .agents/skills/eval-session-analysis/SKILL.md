---
name: eval-session-analysis
description: Analyze agent-dlp-proxy eval session dumps (codex_*.json, claude_*.json) and write a comprehensive Markdown report directly to disk without echoing it to the terminal.
---

# Eval Session Analysis

Analyze `schema_version: 1` session dumps in `.specs/evals/<agent>/session-<NN>/` and write the report **directly to a `.md` file** (do not print the report body to the terminal).

## Output & Token-Saving Rules

1. **Output path:** Write `<agent>-session-<NN>-analysis.md` in the same directory as the target JSON (e.g., `.specs/evals/codex/session-03/codex-session-03-analysis.md`).
2. **Terminal reply:** Reply **only** with a clickable link to the written `.md` file and at most 2–4 concise summary bullets. Never echo tables or the full report in chat.
3. **Strict accuracy:** Report only values directly observed in the JSON (or derived deterministically from it). If a field is zeroed due to a telemetry gap (e.g., `cache_hit_rate_pct: 0.0` in `codex_jsonl`), mark it `Unverified (Telemetry Gap)` rather than guessing.

## Workflow

1. **Read the target JSON** in full (typically ~150–200 lines).
2. **Optionally read 1–2 prior sessions** for the same agent in `.specs/evals/<agent>/` (JSON or analysis `.md` only, not raw logs) to build a cross-session comparison table.
3. **Compute derived metrics:**
   - **Duration:** `duration_seconds` formatted as `Xh Ym Zs`.
   - **Net forwarded vs. `agent_log`:** `headroom.totals.tokens_before - headroom.totals.tokens_saved` vs. `agent_log.total.total_input_tokens`, plus `headroom.totals.requests` vs. `agent_log.total.calls`.
   - **Mutable-context compression (when `cache_read_tokens > 0`):** `tokens_saved / (cache_write_tokens + uncached_input_tokens + tokens_saved)`.
   - **DLP rates:** `requests_with_redactions / requests`, per-kind share (`count / redactions_total`), `bytes_scanned_total` in `MiB` and avg `KiB/req`, cumulative scan time (`scan_latency_ms.count * scan_latency_ms.avg`) and `%` of `duration_seconds`.
   - **Cache & vault efficiency:** `span_cache_snapshot` entry occupancy (`entries / capacity`) and byte occupancy (`bytes / max_bytes`); `vault_snapshot` reuse rate (`reused_total / (minted_total + reused_total)`).
4. **Check standard telemetry gaps & anomalies:**
   - `proxy.upstream_usage.total.calls == 0` (`stack_delta` not captured).
   - `agent_log` cache/reasoning fields all `0` (common for `codex_jsonl`).
   - `headroom.totals.saved_usd == 0.0` while `tokens_saved > 0` (model missing from Headroom pricing table).
   - `span_cache_snapshot.entries == capacity` (entry cap reached despite low byte-budget usage).
   - Request-count delta between `proxy.dlp.requests` and `agent_log.total.calls`.
5. **Write the `.md` report** using the structure below.

## Report Structure

- **Header:** `Source`, `Captured` (`started_at` – `ended_at` + formatted duration), `Mode`, `Agent / Model`, `exit_code`, `Scope ID`.
- **`## 1. Executive Summary`:** Compact 6-row table (`Session`, `Prompt Cache` / `Headroom Compression`, `DLP Security`, `DLP Overhead`, `Protocol / SSE`, `Telemetry Gaps`).
- **`## 2. Detailed Metrics Breakdown`:**
  - `### Token Usage & Reconciliation (agent_log vs. proxy.headroom)`
  - `### DLP Proxy (proxy.dlp)` (traffic, `policy`, `by_kind` table, throughput/latency, `span_cache_snapshot`, `vault_snapshot`, `restoration`)
  - `### Headroom Compression (proxy.headroom)`
  - `### Cross-Session Comparison` (when prior sessions exist)
  - `### Telemetry Gaps & Anomalies`
- **`## 3. Verdict Against Project Priorities`:** Table evaluating all 6 priorities from `AGENTS.md` (`1. Security & confidentiality`, `2. Protocol correctness`, `3. Task completion quality`, `4. Prompt cache efficiency`, `5. Token consumption`, `6. Processing latency`).
- **`## 4. Recommended Actions`:** 2–4 prioritized, concrete follow-ups grounded in the observed metrics.

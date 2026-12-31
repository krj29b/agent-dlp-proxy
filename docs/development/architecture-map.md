# Repository navigation map

## Module ownership

| Path | Responsibility |
|---|---|
| src/agent_dlp/dlp/engine.py | Scanner, vault, JSON traversal |
| src/agent_dlp/dlp/types.py | Detection spans, conflict resolution |
| src/agent_dlp/dlp/registry.py | Ordered detector descriptors, shared prefilters and pattern provenance |
| src/agent_dlp/dlp/secrets.py | Credential detection |
| src/agent_dlp/dlp/known.py | Matching of credentials already masked in the session |
| src/agent_dlp/dlp/embedded.py | Bounded span-preserving embedded and fenced JSON inspection |
| src/agent_dlp/dlp/pii.py | Structured PII detection |
| src/agent_dlp/dlp/normalization.py | [Bounded Unicode inspection and source offsets](adr/ADR-008-unicode-normalization.md) |
| src/agent_dlp/dlp/encoded.py | [Opt-in bounded encoded inspection and policy matching](adr/ADR-009-encoded-inspection-scope.md) |
| src/agent_dlp/dlp/policy.py | Policy loading and validation |
| src/agent_dlp/dlp/identity.py | [Schema 2 per-group and aggregate identities](adr/ADR-007-detector-provenance.md) |
| src/agent_dlp/detectors.py | [Offline detector inventory and comparison](../reference/cli.md#detector-inventory) |
| src/agent_dlp/dlp/provenance.py | Built-in detector-set identity and execution provenance |
| src/agent_dlp/dlp/prose.py | Optional prose NER |
| src/agent_dlp/dlp/local.py | Standalone scanning |
| src/agent_dlp/hooks/ | Agent-native runtime DLP hook adapters and lifecycle |
| src/agent_dlp/dlp/sse.py | JSON and streaming restoration |
| src/agent_dlp/proxy/addon.py | mitmproxy hook dispatch and flow/session lifecycle |
| src/agent_dlp/proxy/request_handler.py | Request classification, scanning, and failure mapping |
| src/agent_dlp/proxy/response_handler.py | Buffered JSON and streaming SSE restoration |
| src/agent_dlp/proxy/transport.py | HTTP framing, codecs, and forwarding rewrites |
| src/agent_dlp/proxy/resource_budget.py | Byte budgets and worker scan admission control |
| src/agent_dlp/proxy/telemetry.py | Session statistics, restoration summaries, and redaction counts |
| src/agent_dlp/proxy/events.py | Flow event schema, outcomes, and bounded JSONL logging |
| src/agent_dlp/proxy/routes.py | Provider and gateway routing |
| src/agent_dlp/proxy/session.py | Run-scoped proxy authorization and session cleanup |
| src/agent_dlp/config.py | Runtime configuration |
| src/agent_dlp/stack/manager.py | Service lifecycle orchestration (`start`, `stop`, `restart`, `ensure`), locking, and legacy CLI |
| src/agent_dlp/stack/health.py | Port readiness probes, process ownership checks, and status state machine |
| src/agent_dlp/stack/state.py | Persisted `processes.json` schema, phase enum, and state validation |
| src/agent_dlp/stack/fs.py | Shared atomic file writes, replacements, and reads with Windows retry |
| src/agent_dlp/stack/stats.py | Headroom live/log probing, combined stats collection, export, and watch CLI |
| src/agent_dlp/stack/dlp_stats.py | Schema validation and projection for `dlp-stats.json` (v1/v2) |
| src/agent_dlp/stack/stats_render.py | Pure plain-text formatting for Headroom and DLP statistics |
| src/agent_dlp/stack/report.py | Session evaluation report assembly, provenance capture, and atomic publishing |
| src/agent_dlp/stack/telemetry_diff.py | Pure before/after delta math for Headroom, DLP, and upstream usage snapshots |
| src/agent_dlp/stack/agent_logs.py | Local usage log readers for Claude Code, Codex CLI, and OpenCode |
| src/agent_dlp/stack/hook_state.py | Eval lifecycle hook metadata persistence and CLI callback entrypoint |
| src/agent_dlp/stack/ca.py | Windows interception CA directory and private-key ACL hardening |
| src/agent_dlp/stack/runner.py | Bounded in-process rolling service log wrapper |
| src/agent_dlp/diagnostics.py | Runtime diagnostics |
| src/agent_dlp/cli.py | CLI interface |
| tests/test_dlp.py (runner), tests/unit/ (unit suites and fixtures), tests/test_integration.py, tests/test_install.sh | Unit, protocol integration, and installer tests |
| tests/docker/ | [Dockerized Linux parity, hermetic E2E, and opt-in prose tests](dockerized-tests.md) |
| install.sh, install-wrappers.sh, scripts/installation.py | Environment receipts, launcher templates and [safe removal](../guides/getting-started.md#remove-an-installation) |
| scripts/repo_map.py, scripts/select_tests.py | Symbol locations and test planning |
| scripts/quality_gate.py | Full local quality gate |
| benchmarks/ | Accuracy, fidelity and performance |
| benchmarks/coding_eval/ | [Coding evaluation](coding-eval.md) with seeded tasks, hidden checks, offline rehearsal and opt-in Codex and Claude subscription qualification |
| benchmarks/qualification.py, queue_profile.py, scope_profile.py | [Offline detector, admission, worker and session measurements](../qualification/offline-performance.md) |
| benchmarks/conformance.py, benchmarks/conformance/ | Synthetic per-case detector conformance suite across scanner, local CLI, hooks, and proxy surfaces |
| benchmarks/leak_corpus.py, benchmarks/leak_corpus.toml | [Leak corpus](leak-corpus.md): synthetic secrets in everyday formats, sent through each request route |
| benchmarks/session_analysis.py, session_schema.py, behavioral_metrics.py | [Offline session reports and replay](../guides/session-analysis.md) |
| benchmarks/edit_cycle_review.py | [Controlled edit-cycle evaluation](../qualification/evidence/2026-12-19/independent-edit-cycles.md) |
| benchmarks/codex_completions.py | [Opt-in Codex JSON event export](../guides/session-analysis.md#opt-in-codex-export) and [verified native observations](../guides/session-analysis.md#verified-native-command-observations) |

## Built-in detector registry

The ordered `DETECTORS` tuples in `secrets.py` and `pii.py` list nine secret and fifteen PII scanner groups. Each entry binds a stable ID to its scanner, named patterns and optional prefilter. A group can produce several categories. Validators, policy checks and priorities stay in the scanners. The version-one digest includes the named patterns, shared validation constants and path patterns. Execution optimizations leave this identity unchanged.

When adding a group, register it in execution order and add positive and negative conformance coverage. Run `DetectorConformanceTests` to check order, coverage and equivalence against direct execution of every scanner. A prefilter may reject input only if every alternative is impossible. Review separators, Unicode and case folding whenever a pattern changes. Shared checks run once per layer and retain no input between calls.

## Documentation routing

- [System topology, request flow, and configuration](architecture.md)
- [Trust boundaries and security invariants](../security/threat-model.md)
- [Runtime dependency decisions](../security/dependency-audit.md)
- [Architecture decision records](adr/)
- [Test selection and fallback](test-impact-map.md)
- [Dockerized Linux parity and hermetic E2E tests](dockerized-tests.md)
- [Failed approaches](dead-ends.md)

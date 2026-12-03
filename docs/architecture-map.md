# Repository navigation map

## Module ownership

| Path | Responsibility |
|---|---|
| dlp/engine.py | Scanner, vault, JSON traversal |
| dlp/types.py | Detection spans, conflict resolution |
| dlp/secrets.py | Credential detection |
| dlp/pii.py | Structured PII detection |
| dlp/policy.py | Policy loading and validation |
| dlp/prose.py | Optional prose NER |
| dlp/local.py | Standalone scanning |
| dlp/sse.py | JSON and streaming restoration |
| dlp_headroom_addon.py | HTTP interception and transport |
| route_registry.py | Provider and gateway routing |
| runtime_config.py | Runtime configuration |
| stack.py, stack_state.py, service_runner.py | Stack lifecycle, persistent state and bounded service logging |
| session_scope.py | Run-scoped proxy authorization and session cleanup |
| diagnostics.py | Runtime diagnostics |
| agent_dlp.py | CLI interface |
| test_dlp.py, test_integration.py, test_install.sh | Unit, protocol integration, and installer tests |
| scripts/repo_map.py, scripts/select_tests.py | Symbol locations and test planning |
| quality_gate.py | Full local quality gate |
| benchmarks/ | Accuracy, fidelity and performance |

## Documentation routing

- [System topology, request flow, and configuration](architecture.md)
- [Trust boundaries and security invariants](threat-model.md)
- [Runtime dependency decisions](dependency-audit.md)
- [Architecture decision records](adr/)
- [Test selection and fallback](test-impact-map.md)
- [Failed approaches](../DEAD_ENDS.md)

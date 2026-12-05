# Troubleshooting and diagnostics

[Documentation index](../README.md) · [Project overview](../../README.md)

## Doctor and synthetic protocol probe

`agent-dlp doctor` checks the selected runtime configuration, required executables and Python packages, and the DLP policy in protected modes. It performs a read-only preflight without starting services or inspecting traffic.

```bash
agent-dlp doctor
agent-dlp doctor --protocol-probe
agent-dlp --mode dlp-only doctor --protocol-probe --json
agent-dlp --route-policy strict status --protocol-probe --json
```

The opt-in probe starts its own temporary stack on free loopback ports with a fixture policy, mock provider, and synthetic client traffic. It leaves a running stack and its files untouched. It requires no provider credentials. Both JSON and SSE cases use the fixed `openai.responses` route label. The probe checks that the addon recognizes and accepts the request, that the mock provider receives the expected forwarded input, and that the client receives a complete response. For SSE it checks text, structured tool arguments, and the terminal event. In protected modes it also checks that the upstream receives a placeholder and the client receives the restored value.

With strict routing in a protected mode, the probe also expects an unregistered path on an intercepted API host to receive a local HTTP 403 with zero requests at the mock provider.

`agent-dlp status` reports `functional_health` separately from lifecycle readiness and route coverage. It shows `not_run` by default and `not_applicable` in compression-only mode. `status --protocol-probe` runs the same isolated DLP check as `doctor` and reports the result for the selected mode and route policy. Results are scoped to the synthetic fixture and do not persist across commands. A failed check exits with code `1` and includes stage diagnostics even when the lifecycle state is `READY`.

Output includes the selected mode and DLP protection separately. Compression-only reports **DLP disabled** and marks restoration `not_applicable`. A stage blocked by an earlier failure is marked `not_run`. Reports contain fixed labels, diagnostic IDs, counts, and remediation text. Probe subprocess logs and DLP statistics are suppressed, and fixture files are cleaned up. The probe checks the synthetic fixture path using the installed runtimes. Live providers, real agent versions, and the user's active stack are outside that coverage.

`--json` writes a versioned report to stdout with top-level diagnostics and route results. Exit codes are `0` for success, `1` for probe failure, `2` for invalid configuration or policy, and `3` for missing runtime requirements.

| Diagnostic ID | What to check when it fails |
| --- | --- |
| `CONFIG_INVALID` / `POLICY_INVALID` | Review the selected runtime TOML or DLP policy. |
| `RUNTIME_MISSING` | Repair the runtime installation for the selected mode. |
| `PROBE_FIXTURE` | Check the local runtime installation and retry the isolated probe. |
| `PROBE_ROUTE_RECOGNITION` / `PROBE_REQUEST_ACCEPTANCE` | Check the route match and supported HTTPS JSON request handling. |
| `PROBE_FORWARDING` | Check mode-specific upstream routing and request handling. |
| `PROBE_RESPONSE_COMPLETION` / `PROBE_PLACEHOLDER_RESTORATION` | Check response framing, format, or restoration for the reported transport. |
| `PROBE_STRICT_ROUTE_POLICY` | Check that the unregistered route receives a local 403. The count is the number of requests observed at the mock provider. |


# Agent DLP Proxy

**Local data loss prevention and context compression for AI coding agents.**

Agent DLP Proxy masks detected secrets and personal data in supported coding-agent requests before they reach a model provider. In combined mode it compresses the sanitized context using Headroom, then restores matching placeholders locally in supported responses.

[Quick start](#quick-start) · [Compatibility](#compatibility) · [Protection boundary](#protection-boundary) · [Documentation](docs/README.md)

## Quick start

Use the [verified source archive](docs/reference/release-verification.md#verify-a-tagged-release) for the managed proxy. The wheel provides the importable Python library and omits the stack installer and test fixtures.

Install [uv](https://docs.astral.sh/uv/) and open **Bash on Linux or macOS** or **Git Bash on Windows**. From the extracted directory, run these two commands in order. Setup downloads Python and packages. The probe needs no agent or API key.

```bash
bash ./install.sh --bin-dir "$PWD/.build/bin" --no-path-update
bash ./agent-dlp.sh status --protocol-probe
```

Check for **`State READY`** and **`Functional DLP health pass`**. The first describes the running stack. The second verifies masking and restoration with a separate synthetic provider on loopback. Protection applies to mapped traffic routed through the proxy. [If either check fails](docs/guides/getting-started.md#first-run-problems), resolve it before launching an agent.

To finish the trial, run `bash ./agent-dlp.sh stop`. To keep using the stack, add the launchers to this shell from the same directory.

```bash
export PATH="$PWD/.build/bin:$PATH"
```

## Run a coding agent

With a supported agent already installed and configured for its commercial API-key endpoint, launch it from your project directory:

```bash
agent-dlp run codex   # or: agent-dlp run claude / agent-dlp run opencode
agent-dlp stats --watch
agent-dlp stats --export eval-run.json
agent-dlp stop --save-stats eval-run-final.json
```

For workload evaluation, enable per-flow metadata logging with `--event-log` (writing `logs/dlp-events.jsonl`) and summarize runs offline via `python -m benchmarks.eval_report logs/dlp-events.jsonl --stats eval-run-final.json`.

For a single coding session, see [offline session analysis](docs/guides/session-analysis.md) for scoped proxy summaries, repeated failures and duplicate reads from optional tool replay.

See [getting started](docs/guides/getting-started.md) for mode selection, recovery and removal. Finish active agent sessions before stopping or restarting the stack.

## See it work

After installation, try the standalone scanner with synthetic input. No provider credentials or running proxy are required.

```bash
printf 'Contact: %s@%s\n' dev example.invalid | agent-dlp sanitize --stdin
```

Expected output:

```text
Contact: [REDACTED:EMAIL_ADDRESS]
```

The standalone sanitizer uses irreversible category markers. The proxy uses session-scoped, reversible placeholders instead. See the [CLI reference](docs/reference/cli.md#scanning-local-files-and-stdin).

For supported coding agents, opt-in native runtime hooks (`agent-dlp hooks install` and `agent-dlp hooks doctor`) can also inspect prompts and tool calls locally before execution without running the proxy or installing a CA. See the [runtime hooks reference](docs/reference/cli.md#agent-native-runtime-hooks) and [user guide](docs/guides/user-guide.md#using-runtime-hooks).

### Used in development

We use Agent DLP Proxy to develop this project. In one 4-hour, 28-minute Codex session, Headroom processed **36.14 million cumulative input tokens** across 245 requests and saved **4.74 million tokens** through context compression (**13.12%**). The proxy recorded **7,863 redactions** and **zero streaming restoration fallbacks**.

[Development session results](docs/qualification/development-session-results.md)

## Compatibility

| Agent or caller | Built-in coverage |
| --- | --- |
| Codex using an OpenAI API key | Responses and Chat Completions |
| Claude Code using an Anthropic API key | Messages and token counting |
| OpenCode using a direct Anthropic, OpenAI, or Gemini API key | Direct built-in routes (best effort; see [OpenCode setup](docs/reference/cli.md#opencode-v2)) |
| Gemini Developer API callers | Generation and token counting; no built-in launcher ([manual client setup](docs/guides/user-guide.md#using-the-proxy-with-other-clients)) |
| Other agents and gateways | Operator-owned route packs |
| ChatGPT subscription OAuth and Antigravity / Cloud Code Assist | Excluded from built-in support |

Supported platforms include Linux x64 and ARM64, Apple silicon macOS, and Windows x64 with Git Bash. Support is based on offline protocol fixtures and clean-install CI ([P1 installation qualification](docs/qualification/p1-qualification.md)), not verified live providers or specific coding-agent versions. See the [compatibility policy](docs/reference/compatibility-policy.md) for the full proxy matrix and [runtime hook adapter tiers](docs/reference/compatibility-policy.md#runtime-hook-adapters).

## How it works

```mermaid
flowchart LR
    A[Coding agent] --> B[Local DLP proxy]
    B --> C[Local Headroom]
    C --> D[Model provider]
    D --> C --> B --> A
    B <--> V[In-memory session vault]
```

In combined mode, deterministic secret and structured PII detection plus optional local policy run before compression. The original-value mapping stays in the local session vault ([ADR-005](docs/development/adr/ADR-005-deterministic-session-placeholders.md)). See [system architecture](docs/development/architecture.md), [detection scope](docs/security/detection.md), and the offline [benchmark](docs/development/benchmarks.md) and [performance regression](docs/qualification/performance-regressions.md) suites (deterministic synthetic corpus and loopback fixtures, not live model quality).

| Mode | Behavior |
| --- | --- |
| `combined` (default) | DLP masking, compression and local restoration |
| `dlp-only` | DLP masking and restoration without Headroom |
| `compression-only` | Compression only; **DLP disabled** |

Select the mode using `--mode`, `DLP_MODE`, or runtime TOML. See [operating modes](docs/guides/user-guide.md#operating-modes) and [ADR-001](docs/development/adr/ADR-001-independent-operating-modes.md).

## Protection boundary

This tool reduces accidental disclosure; it is not network-wide DLP or a guarantee of zero leakage.

- Protection applies to eligible JSON fields on mapped HTTPS POST routes in the protected modes. Detection can miss sensitive data or redact benign text.
- The default `compatible` route policy passes unregistered paths on intercepted API hosts through without scanning. `strict` rejects them locally and rejects detected sensitive values in preserved JSON fields as documented in [request field coverage](docs/reference/request-field-coverage.md).
- Authorization headers, cookies, URL parameters, traffic outside the proxy and separate OAuth sign-in domains are outside inspection scope. Compression-only mode provides no DLP protection.
- Restoration is session-scoped by default; restarting or stopping clears mappings. Protect the local account, CA private key, configuration and any restored agent history.
- `agent-dlp stats` reports expected mapping misses when a response echoes a recently evicted placeholder from its active scope. The placeholder stays in the response. Re-send the original input in the active session to recreate the mapping, or start a fresh conversation. The in-memory diagnostic history holds up to 256 evicted placeholders of up to 128 bytes per scope for up to one hour. Removing the scope or restarting clears that history along with the mappings.
- The optional prose NER profile is excluded from the qualified release. See [dependency audit](docs/security/dependency-audit.md).

Read the [threat model](docs/security/threat-model.md) for the authoritative trust boundary, [P0 security invariants](docs/qualification/p0-requirements.md) and [protocol qualification](docs/qualification/protocol-compatibility.md) for test evidence, and [SECURITY.md](.github/SECURITY.md) for private vulnerability reporting.

## Documentation

| Section | Start here |
| --- | --- |
| Guides | [Installation](docs/guides/getting-started.md), [daily usage](docs/guides/user-guide.md), [troubleshooting](docs/guides/troubleshooting.md) |
| Reference | [CLI](docs/reference/cli.md), [configuration](docs/reference/configuration.md), [compatibility](docs/reference/compatibility-policy.md), [release verification](docs/reference/release-verification.md) |
| Security | [Threat model](docs/security/threat-model.md), [detection](docs/security/detection.md), [incident response](docs/security/incident-response.md), [dependency audit](docs/security/dependency-audit.md) |
| Development | [Architecture](docs/development/architecture.md), [navigation map](docs/development/architecture-map.md), [ADRs](docs/development/adr/), [benchmarks](docs/development/benchmarks.md) |
| Qualification | [Evidence and regression records](docs/README.md#qualification) |

See the [complete documentation index](docs/README.md).

## Contributing and license

See [CONTRIBUTING.md](.github/CONTRIBUTING.md) for development setup, tests and required quality gates. The code is licensed under the [MIT License](LICENSE). Third-party optional model licenses are described in [detection scope](docs/security/detection.md#optional-model-licenses).

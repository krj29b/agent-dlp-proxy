# Compatibility, support, and deprecation policy

This policy applies to `agent-dlp-proxy` 0.9.x and is versioned with the repository. It defines what each release supports, what operators own, and how breaking changes are announced. The [release versioning rules](release-verification.md#what-a-version-change-means) define which version increment a change requires. This document defines the support scope and the notice given before removal.

## Support levels

| Level | Meaning |
| --- | --- |
| **Supported** | Verified by CI on every pull request. Defects are fixed in the next PATCH or MINOR release. |
| **Best effort** | Expected to work and covered by unit or offline tests, but not exercised end to end in CI. Reports are accepted. Fixes are not guaranteed. |
| **Operator-owned** | Configured and maintained by the operator. The project validates the input and enforces its safety limits, but does not verify behavior against third-party services. |
| **Excluded** | Not part of the release. The project rejects it where possible or documents that it is unprotected. |

Only the latest release receives fixes. Security fixes follow [SECURITY.md](../../.github/SECURITY.md).

## Support matrix

### Platforms

| Platform | Level | Evidence |
| --- | --- | --- |
| Linux x64 (`ubuntu-latest`) | Supported | Quality gate, clean install in all three modes, upgrade and rollback, full-stack integration |
| Linux ARM64 (`ubuntu-24.04-arm`) | Supported | Quality gate, clean install in all three modes, upgrade and rollback |
| macOS on Apple silicon (`macos-latest`) | Supported | Quality gate, clean install in all three modes, upgrade and rollback |
| Windows x64 (`windows-latest`, Git Bash for installation) | Supported | Quality gate, clean install in all three modes, upgrade and rollback, PowerShell lint |
| macOS on Intel, Windows on ARM64, other Unix systems | Best effort | No CI coverage |
| Windows without Git Bash | Best effort | `python -m agent_dlp` runs from PowerShell. `install.sh` and the shell wrappers require Bash. |

The [CI workflow](../../.github/workflows/ci.yml) lists these jobs. See the [installation qualification record](../qualification/p1-qualification.md) for platform results.

### Runtimes and pinned dependencies

| Component | Supported version | Notes |
| --- | --- | --- |
| DLP runtime (`.venvs/runtime`) | CPython 3.12 (managed by `uv`) | `requires-python = ">=3.12"`. CI and the installer use 3.12. Later 3.x versions are best effort until CI adopts them. |
| Headroom runtime (`.venvs/headroom`) | CPython 3.12 (managed by `uv`) | Required in `combined` and `compression-only` modes. Not used in `dlp-only` mode. |
| Quality tools (`.venvs/quality`) | CPython 3.12 | Contributor tooling only |
| `mitmproxy` | `12.3.2` | Exact pin in `pyproject.toml` and the hash-locked `constraints/dlp.txt` |
| `headroom-ai[proxy]` | `0.45.0` | Exact pin in the `headroom` dependency group and `constraints/headroom.txt` |
| `psutil`, `certifi` | Exact pins in `pyproject.toml` | Updated through the locked constraints |
| `uv` | Any version that can install the hash-locked constraints | The local qualification used `uv 0.13.5` |

Each release supports only the exact dependency versions in its constraint files. Installing different versions in the managed environments is unsupported. Dependency updates follow the version rules, so a dependency security fix is a PATCH release. See the [dependency audit](../security/dependency-audit.md) for open findings.

### Coding agents and provider routes

| Agent or caller | Built-in route | Level |
| --- | --- | --- |
| `codex` with an OpenAI API key | `api.openai.com` Responses and Chat Completions | Supported (offline transcripts) |
| `claude` with an Anthropic API key | `api.anthropic.com` Messages and token counting | Supported (offline transcripts) |
| `opencode` with a direct Anthropic, OpenAI, or Gemini API key | Direct built-in routes (`opencode.jsonc` OpenAI transport `"http"`) | Best effort (launcher & report parsing unit-tested) |
| Gemini Developer API callers | `generativelanguage.googleapis.com` generation and token counting | Supported. [Loopback tests](../../tests/test_integration.py) verify the Google destination and preserve the requested `/v1` path in all three modes. Token counts are synthetic. See [manual client setup](../guides/user-guide.md#using-the-proxy-with-other-clients). |
| Other agents and gateways | Registered in an operator route pack | Operator-owned |
| ChatGPT subscription OAuth (`chatgpt.com/backend-api/`), Antigravity / Cloud Code Assist (`v1internal`) | None | Excluded |

The project does not pin or test specific `codex` or `claude` CLI versions. Support means that the documented API wire formats pass the [protocol compatibility matrix](../qualification/protocol-compatibility.md) with synthetic transcripts. Live providers and installed agent versions are unverified. If an agent release changes its transport, for example to WebSocket or a new endpoint, that agent is best effort until the matrix covers the new contract.

### Runtime hook adapters

`agent-dlp hooks` and `agent-dlp hook <runtime>` expose an extensible `HookRegistry` (`src/agent_dlp/hooks/adapters.py`) for local runtime lifecycle integration:

| Runtime | Settings target | Default installed events | Modes | Level |
| --- | --- | --- | --- | --- |
| `claude-code` | `~/.claude/settings.json` | `UserPromptSubmit`, `PreToolUse` (`PostToolUse` parseable, not installed by default) | `monitor`, `enforce`, `strict` (`onFailure: "block"`, floor `2.1.295`) | `qualified` adapter contract (unit/contract CI; live client builds unverified) |
| `codex` | `~/.codex/hooks.json` | `UserPromptSubmit`, `PreToolUse` (`PostToolUse` parseable, not installed by default) | `monitor`, `enforce` (`strict` refused; crash/timeout fail-closed unverified) | `qualified` adapter contract (unit/contract CI; live client builds unverified) |
| `gemini-cli` | `~/.gemini/settings.json` | `BeforeAgent`, `BeforeTool` (`AfterTool`/`PostToolUse` parseable, not installed by default) | `monitor`, `enforce` (`strict` refused) | `candidate` (Best effort; unit-tested wire adapter) |
| `cursor` | `~/.cursor/hooks.json` | `beforeSubmitPrompt`, `beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution` (`after*` diagnostic only, not installed by default) | `monitor`, `enforce` (`strict` refused; post-tool diagnostic only) | `candidate` (Best effort; unit-tested wire adapter) |
| `opencode` | `~/.config/opencode/agent-dlp-hooks.json` | `UserPromptSubmit`, `tool.execute.before` (`tool.execute.after` parseable, not installed by default) | `monitor`, `enforce` (`strict` refused) | `candidate` (Best effort; unit-tested wire adapter) |
| Custom `HookAdapter` via `HookRegistry.with_adapter` | Adapter-defined | Adapter-defined | Adapter-defined | Operator-owned |

`hooks doctor` and `hooks status --probe` verify every default-installed registration structurally before invoking the saved command with synthetic benign and sensitive payloads (`probe_kind: "direct_synthetic"`, `runtime_invocation_verified: false`). Direct command probes do not prove that a live agent build invoked the hook.

## Built-in routes and operator route packs

[ADR-003](../development/adr/ADR-003-route-registry-di.md) defines this boundary.

**The project owns:**

- The built-in routes in `src/agent_dlp/proxy/routes.py` (`DEFAULT_ROUTES`) for the documented commercial API-key endpoints listed above, and the default agent allowlist (`codex`, `claude`, `opencode`).
- The route pack schema (`schema_version = 1`), its validation rules, and its safety limits: DNS host names only, no IP literals or `localhost`, HTTPS on port 443, at most 64 routes and 32 agents, path patterns of at most 256 characters that meet the [linear-time pattern rules](configuration.md#route-path-patterns), and files of at most 256 KiB.
- The SSE and JSON envelopes that `src/agent_dlp/dlp/sse.py` can restore. A provider whose stream framing differs from these envelopes needs a core parser change.

**The operator owns:**

- Every route pack loaded through `paths.routes_files`, `DLP_ROUTES_FILES`, or `--routes-files`, and the choice of hosts, paths, and agents it adds.
- Whether a routed endpoint follows the provider's terms of service, and whether that endpoint behaves like the envelope family it is mapped to.
- Keeping route packs valid across upgrades. A pack that fails validation stops startup before the stack reports protected readiness.

A route pack does not move an endpoint into the supported tier. Bugs in a core parser or in DLP behavior found through an operator route are accepted when they reproduce with synthetic data on a built-in route or an equivalent fixture.

### Upgrading route packs from 0.7.x

Version 0.8.0 tightens route validation to bound matching time. A pattern accepted in 0.7.x can now prevent startup. Review the [route path rules](configuration.md#route-path-patterns) and check representative paths with `agent-dlp --routes-files routes.toml config explain-route HOST PATH`. For example, if a deployment name occupies one path segment, replace `/deployments/.+/chat` with `/deployments/[^/]+/chat`. Verify that every intended endpoint still matches.

On registered hosts, paths longer than 2,048 characters now return HTTP 414. The limit excludes the query string.

## Upstream protocol changes

Mapped routes accept HTTPS `POST` requests with JSON bodies and `identity`, `gzip`, `deflate`, or `zstd` content encoding, within the bounded decompression limit. The proxy rejects any other request on a mapped route with HTTP 415 and a fixed reason category (`websocket_upgrade`, `method`, `transport`, `content_type`, `content_encoding`, `trailers`). It rejects a path longer than 2,048 characters on a registered host with HTTP 414 and reason `path_length`. It does not forward the request unscanned. Traffic to unmapped hosts and paths is outside DLP coverage, as the [threat model](../security/threat-model.md) states.

When a provider or agent changes its protocol, for example by moving to WebSocket, HTTP/2-only transport, a new compression scheme, or a new SSE event shape:

1. The affected route stays fail-closed (415) or keeps working with the existing contract. The proxy never downgrades to unscanned forwarding.
2. The change is reproduced with synthetic data and recorded as described in [Updating the matrix](../qualification/protocol-compatibility.md#updating-the-matrix).
3. Supporting the new contract is a MINOR release that adds the fixture, tests, and matrix row. If the old contract is removed, the deprecation lifecycle below applies.
4. Until then, the release notes and this page list the affected agent as best effort.

## Deprecation lifecycle

This lifecycle applies to documented CLI commands and flags, exit codes, `agent-dlp.toml` keys and environment variables, `dlp-policy.toml` keys, route pack schemas, machine-readable JSON output, and the installed wrappers (`agent-dlp`, `safe-codex`, `safe-claude`, `safe-ai-stats`, `safe-ai-stop`).

1. **Notice.** The release that deprecates an item lists it under a *Deprecations* heading in the release notes and in the [deprecation register](#deprecation-register) below. The notice names the replacement and the earliest release that may remove the item.
2. **Warning.** From the deprecation release onward, using the item prints one warning to stderr. The warning never goes to stdout or JSON output, and the exit code does not change. A deprecated TOML key or schema version is still accepted and reported by `agent-dlp doctor`.
3. **Notice window.** During 0.x, removal can happen no earlier than the second MINOR release after the notice. For example, an item deprecated in 0.3.0 can be removed in 0.5.0. From 1.0.0 onward, removal requires a MAJOR release, and the item stays deprecated for at least one MINOR release first.
4. **Removal.** The removal release lists the item under *Breaking changes* with migration steps. A removed TOML key or schema version fails validation with `CONFIG_INVALID` or `POLICY_INVALID` and exit code `2`. The proxy never ignores it silently.

**Exceptions.** A protection-weakening defect or a security fix can remove or change behavior without the notice window. The release notes explain the change and the migration. An input that was never documented, or that was documented as experimental, has no notice window.

**Schema versions.** A new schema version for the runtime configuration, route packs, or JSON output follows MINOR rules while the previous version stays accepted. Dropping the previous version is a removal and follows the full lifecycle. The policy file is currently unversioned. It gets `schema_version` before any incompatible change.

### Deprecation register

| Item | Status | Replacement | Deprecated in | Removable from |
| --- | --- | --- | --- | --- |
| `safe-ai.sh` (sourced shell functions), `start-stack.sh` | Removed in PR #16, before this policy took effect | `agent-dlp run`, `agent-dlp start` | — | — |
| `claude.sh`, `codex.sh`, `run-agent.sh`, `run-agent.ps1`, `safe-ai.ps1` | Removed in v0.3.0 (PR #31) | `agent-dlp run <agent>` or installed wrappers | — | — |
| `safe-codex`, `safe-claude`, `safe-ai-stats`, `safe-ai-stop` | Legacy, supported. Not deprecated. | `agent-dlp run`, `agent-dlp stats`, `agent-dlp stop` | — | — |

## Optional and excluded profiles

| Profile | Status |
| --- | --- |
| Default code-first DLP (`dlp/` excluding `dlp/prose.py`) | Supported. Standard library only. |
| `prose` NER (`dlp/prose.py`, `DLP_PROSE_NER=1` / `[prose_ner]`) | Excluded. The source is kept, but `--with-prose`, the `prose` extra, and its constraints are disabled because of unresolved Transformers/Optimum advisories. See the [dependency audit](../security/dependency-audit.md). |

**Re-enabling an excluded profile.** All of the following must hold in one MINOR release:

- A dependency set that resolves without known critical or high advisories, or only with expiring, documented audit exceptions.
- A hash-locked constraint file, a CI audit job for the profile, and a clean-install job on at least Linux x64.
- Canary, clean-code false-positive, and latency tests for the profile that pass in CI.
- An updated support matrix and dependency audit.

**Permanent removal.** If a profile stays excluded for two consecutive MINOR releases without a viable dependency path, the maintainer may deprecate its source and settings under the deprecation lifecycle and then remove them. The default code-first path never depends on an optional profile.

## Changing this policy

Changes to the support matrix or the deprecation rules go through a pull request that updates this page and the affected release notes. Dropping a supported platform, runtime version, or agent follows the deprecation lifecycle. Adding one requires the CI evidence listed in the matrix.

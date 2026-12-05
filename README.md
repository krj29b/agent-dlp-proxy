# agent-dlp-proxy

Local code-first DLP and token-compression proxy stack for CLI coding agents (`codex` and `claude` using documented API-key / commercial gateway endpoints). The mitmproxy addon applies a **code-first, deterministic DLP engine** to JSON payloads before forwarding them to Headroom for context optimization, and restores original values whenever the provider returns the corresponding placeholders.

```text
CLI agent → mitmproxy (dlp/ code-first DLP) → Headroom → provider
CLI agent ← mitmproxy (session map)         ← Headroom ← provider
```

| Port on `127.0.0.1` | Service | Supported model routes |
| --- | --- | --- |
| `8080` | mitmproxy | Entry point for CLI agents |
| `8781` | Headroom for Anthropic | `api.anthropic.com` for Messages and token counting |
| `8782` | Headroom for OpenAI | `api.openai.com` for Chat Completions and Responses |
| `8783` | Headroom for Google | `generativelanguage.googleapis.com` for Gemini API generation and token counting |

See [docs/architecture.md](docs/architecture.md) for the component topology, request/SSE restoration flow, and stack lifecycle diagrams.

For a tagged installation, follow the [release verification and versioning guide](docs/release-verification.md) before extracting the source archive. The [compatibility, support, and deprecation policy](docs/compatibility-policy.md) lists supported platforms, runtimes, agents, and how breaking changes are announced.

## Protection Layers

The scanner in `dlp/` uses Python 3.12+'s standard library for its default layers (instant startup, no ML dependencies required):

1. **Layer 1 — Code-aware secrets (`dlp/secrets.py`)**: PEM private keys, provider-prefixed API tokens (OpenAI, Anthropic, AWS, GitHub, GitLab, GCP, Slack, Stripe, HuggingFace, PyPI, npm, SendGrid, Age, Vault), header-validated JWTs, `Authorization` headers, URI credentials, JSON `SECRET_KEYS`, and context-gated assignment secrets (`password`, `hasło`, `api_key`, etc.) with filters for type hints, null/env/call expressions, and Git/SHA hashes.
2. **Layer 2 — Validated structured PII (`dlp/pii.py`)**: IPv4/IPv6 (masking private + public IPs while allowing loopback `127.0.0.0/8`, `0.0.0.0`, `::1`, RFC 5737/3849 documentation ranges, version strings, and `::` code slices), emails, ISO 7064 mod-97 IBANs, Luhn-validated credit cards, checksum-validated Polish `PESEL` and `NIP`, formatted phone numbers, Polish legal suffixes (`Sp. z o.o.`, `Sp. k.`, `Sp. j.`), and local OS usernames in home-directory paths (`C:\Users\<user>`, `/home/<user>`, `/Users/<user>`).
3. **Layer 3 — Local policy (`dlp/policy.py`, `dlp-policy.toml`)**: Optional gitignored TOML policy file (see `dlp-policy.example.toml`) for custom `deny_terms`, `internal_domains`, multi-word-safe `allow_terms`, and toggles for private IPs / local usernames.
4. **Layer 4 — Prose-only NER (`dlp/prose.py`, excluded from first qualified release)**: Kept in source behind `DLP_PROSE_NER=1` / `[prose_ner]`, but the `prose` packaging extra and `./install.sh --with-prose` are excluded from the first qualified release due to unresolved upstream Transformers/Optimum ONNX dependency advisories (see [dependency audit](docs/dependency-audit.md)).

Headroom disables telemetry and the Kompress model while keeping its other optimizations active.

## Protection boundary

Combined and DLP-only modes reduce accidental disclosure on mapped HTTPS JSON API requests (`api.anthropic.com`, `api.openai.com`, and `generativelanguage.googleapis.com`). DLP scans eligible JSON string values before forwarding using deterministic placeholders keyed to an isolated per-launcher-session `SessionVault` in RAM (with an independent 256-bit HMAC key per session), and restores matching placeholders in supported response fields across single and multi-turn stateful conversations within that session. Unauthenticated or missing proxy sessions fall back to ephemeral single-flow restoration rather than a shared vault; set `proxy.vault_scope = "shared"` (`DLP_VAULT_SCOPE=shared` / `--vault-scope shared`) only if you explicitly want legacy single-scope vault sharing across clients. Authorization headers, session cookies, URL parameters, skipped JSON fields, and traffic to separate OAuth sign-in domains are outside DLP coverage. Consumer subscription OAuth routes (`chatgpt.com/backend-api/`) and Antigravity / Cloud Code Assist (`agy` / `v1internal`) are excluded from the built-in release; operators can attach custom gateways or external route packs explicitly via `paths.routes_files` (`DLP_ROUTES_FILES` / `--routes-files`). Detection depends on the enabled rules and can miss sensitive data or redact benign text.

Set `proxy.route_policy = "strict"` to return a local HTTP 403 for unregistered paths on intercepted API hosts. The default `compatible` policy passes these requests through without scanning. See [Route coverage policy](#route-coverage-policy).

Full-stack fixtures use local mock providers for representative JSON routes and OpenAI Responses streaming. Other provider streaming formats have parser tests. See the [threat model](docs/threat-model.md#verified-coverage) for the verification matrix and the [security policy](SECURITY.md) for vulnerability reporting.

## Running the stack

After setting up the runtime environments, install `agent-dlp` and the existing wrappers into your `PATH`. The default directory is `~/bin`. Use `./install-wrappers.sh --bin-dir /path` to select another directory.

```bash
./install-wrappers.sh
```

Run these commands from your project directory:

```bash
agent-dlp --help
agent-dlp --version
agent-dlp run codex -- --help   # pass --help to Codex
agent-dlp stats --watch
agent-dlp stats --json --recent 0
agent-dlp stop
```

Use `agent-dlp start` to start the stack without launching an agent. `agent-dlp run` supports `codex` and `claude` by default (plus any agents registered in an external route pack). It waits for stack readiness and sets the loopback proxy and CA environment for the child. On Windows it can launch native executables and standard npm Node.js shims. For arguments that require avoiding the Windows batch-file quoting layer, run `-m agent_dlp` with the runtime Python as shown below.

### Operating modes

| Mode | Services | Protection on mapped routes |
| --- | --- | --- |
| `combined` (default) | mitmproxy and Headroom | DLP masks detected values before compression and restores matching placeholders locally. |
| `dlp-only` | mitmproxy | DLP masks detected values before forwarding over verified HTTPS to the original provider and restores matching placeholders locally. |
| `compression-only` | mitmproxy router and Headroom | **DLP disabled.** Headroom and the provider can receive sensitive content from the original request. |

Select a mode with `--mode` before the command, with `DLP_MODE`, or with `mode` in `agent-dlp.toml`. Legacy `safe-*` agent launchers accept the two protected modes. To switch modes, finish your active agent sessions and restart with the new setting. An active stack rejects launches that request a different mode. Required service failures stop the operation in the selected mode.

```bash
agent-dlp --mode dlp-only run codex
agent-dlp --mode compression-only config show
```

All three modes use the same mapped HTTPS JSON API routes for the agents listed above. The local mock-provider suite verifies representative JSON routes for OpenAI, Anthropic, and Gemini, plus OpenAI Responses SSE in each mode. See the [threat model](docs/threat-model.md#verified-coverage) for the platform and fixture limits.

### Command behavior and legacy wrappers

Management commands return `0` on success, `1` for a stack or local I/O failure, `2` for invalid usage or policy, and `3` for a missing stack runtime. Before launching a child, `run` returns `127` for an unavailable agent. Once launched, the child supplies the exit status. An interrupted CLI returns `130`. Use `agent-dlp stats --help` for the refresh and recent-event options.

The installer also provides the legacy `safe-*` wrappers. The agent wrappers auto-start the stack, print session statistics to stderr on exit, and leave the stack running:

```bash
safe-codex                # or safe-claude from any directory
safe-ai-stats             # session tokens, compression, saved $, DLP counts, and recent redacted tokens
safe-ai-stats --watch     # live-refreshing dashboard (default 2s; pass e.g. --watch 1)
safe-ai-stop
```

After updating an existing checkout, rerun `bash ./install-wrappers.sh` with your usual wrapper directory to refresh the installed `safe-codex` and `safe-claude` launchers. For a direct PowerShell launch from the checkout, run `& .\.venvs\runtime\Scripts\python.exe -m agent_dlp run codex` or substitute `claude`.

You can also use the unified CLI directly from the checkout:

```bash
cd ~/agent-dlp-proxy
bash ./agent-dlp.sh start
bash ./agent-dlp.sh run codex   # or run claude
bash ./agent-dlp.sh stats
bash ./agent-dlp.sh stop
```

If your shell startup file sources `safe-ai.sh`, remove that line and use `agent-dlp run codex` or `agent-dlp run claude`.

From PowerShell without Cygwin:

```powershell
Set-Location "$HOME\agent-dlp-proxy"
.\.venvs\runtime\Scripts\python.exe -m agent_dlp run codex -- --help
.\.venvs\runtime\Scripts\python.exe -m agent_dlp stats
.\.venvs\runtime\Scripts\python.exe -m agent_dlp stop
```

### Lifecycle and status

```bash
agent-dlp status
agent-dlp status --json
agent-dlp restart
```

`start` leaves a ready stack running when it already matches the selected configuration. `stop` can be repeated. `restart` stops owned services and starts the selected configuration. Stopping or restarting rotates the in-memory placeholder HMAC key and clears active session mappings, so placeholders from earlier turns cannot be restored after a restart. Stop and restart warn before interrupting an owned stack. Finish active agent sessions before either command, including sessions launched through the legacy wrappers. Launches and health checks never stop a degraded stack automatically.

Status reports the lifecycle state, running or last-recorded mode when known, configured mode, and protection separately. It lists each configured component and its readiness or port conflict. JSON output uses schema version 1 and includes a fixed reason code and remediation when available. A status report can be read successfully even when the stack is degraded or failed.

| State | Meaning |
| --- | --- |
| `STOPPED` | No managed services are active. Status can still report a stale registry or occupied port. |
| `STARTING` | A lifecycle command is bringing up the selected services. |
| `READY` | Required listeners belong to the recorded services, readiness checks pass, and the client CA bundle exists. |
| `DEGRADED` | A required component is unhealthy, a trust bundle is missing, or the running and requested configurations differ. |
| `STOPPING` | A lifecycle command is shutting down owned services. |
| `FAILED` | A lifecycle operation failed or was interrupted, or the process registry could not be verified. |

Process ownership uses a PID and its creation time. Lifecycle commands use a checkout-level lock to keep concurrent invocations from starting duplicate stacks. Startup and shutdown use the configured timeouts. Each managed service keeps up to two 1 MiB segments of Python output. Native writes to the inherited descriptor, such as Headroom watchdog dumps, go to the discard stream. The watchdog remains enabled. Statistics use live counters when available and can fall back to the retained logs.

### Customizing local policy

Copy `dlp-policy.example.toml` to `dlp-policy.toml` (gitignored) or set `DLP_POLICY_FILE` to a custom path. Relative environment paths resolve from the repository root. The Python API can select a file explicitly with `load_policy(path)`, which takes precedence over the environment.

When `DLP_POLICY_FILE` is unset or blank, the proxy reads the repository's optional `dlp-policy.toml` and uses built-in defaults if that file is absent. A missing explicit file, unreadable file, or invalid policy prevents startup. Policies must be UTF-8 TOML of at most 256 KiB and use the keys in the example. Deny terms are literal strings, internal domains are literal ASCII DNS suffixes, and the prose NER threshold must be between 0 and 1.

The prose NER environment variables override their corresponding TOML settings after validation. Boolean overrides accept `1`, `true`, `yes`, `on`, `0`, `false`, `no`, and `off` (case-insensitive). Blank boolean overrides use the TOML setting. To enable optional prose NER:

```bash
DLP_PROSE_NER=1 bash ./agent-dlp.sh start
```

You can override the default prose NER models with any HuggingFace token-classification model (including commercial-friendly Apache-2.0/MIT models) via `DLP_PROSE_EN_MODEL` / `DLP_PROSE_PL_MODEL` or `[prose_ner]` in `dlp-policy.toml`.

### Using the agent-dlp skill

The [agent-dlp skill](skills/agent-dlp/SKILL.md) helps coding agents minimize
sensitive input and use the local scanner. To use it directly, ask the agent to
follow the skill and provide the absolute path to its `SKILL.md`. The skill
provides advisory guidance. The scanner, proxy, and any runtime hooks apply
their own policies independently.

To pass the skill to a single launched process, configure a route pack with
arguments supported by your installed agent. For example, Claude Code can
append the skill file to its system prompt. [Claude Code CLI reference](https://code.claude.com/docs/en/cli-reference#system-prompt-flags)

```toml
schema_version = 1

[[agents]]
name = "claude"
skill_args = ["--append-system-prompt-file", "{skill_file}"]
```

```bash
agent-dlp --routes-files ./agents.toml run --with-skill claude
agent-dlp --routes-files ./agents.toml config show --json
```

Place launcher options before the agent name and agent arguments after it.
The launcher passes the configured arguments only when you use `--with-skill`.
It expands `{skill_file}` to the absolute path to `SKILL.md`, `{skill_dir}` to
its directory, and `{skill_root}` to that directory’s parent. Use
`run --with-skill --skill-dir PATH` to select another skill directory. The
launcher passes the existing path directly and leaves the worktree untouched.

The last declaration with `skill_args` wins for each agent. A name-only
declaration preserves any earlier template. The `agents` array in
`config show --json` lists the effective templates.

### Scanning local files and stdin

`agent-dlp scan` reports detections in a single UTF-8 file or on stdin. `agent-dlp sanitize` writes UTF-8 text with detected spans replaced by markers such as `[REDACTED:EMAIL_ADDRESS]`. Both commands work with the stack stopped and use the local DLP policy without requiring a CA or proxy.

```bash
agent-dlp scan --json config.py
agent-dlp scan --stdin < input.txt
agent-dlp --dlp-policy-file team-policy.toml sanitize input.txt > sanitized.txt
agent-dlp sanitize -- --leading-dash.txt
```

Use one file path or `--stdin`. Input is limited to 8 MiB and must be strict UTF-8. An optional UTF-8 BOM is removed. File input must be a regular file. Final-component symlinks, Windows reparse points, and input containing NUL bytes are rejected. Sanitization preserves other text and line endings, and the command never rewrites the input file.

Policy selection uses `--dlp-policy-file` (relative to the working directory), then `DLP_POLICY_FILE`, then the optional `dlp_policy_file` key under `[paths]` in the selected runtime TOML. That key is used by the local commands. Relative paths from the environment or TOML resolve from the checkout root. Select the runtime TOML with `--config-file` or `DLP_CONFIG_FILE`; the default is the checkout's optional `agent-dlp.toml`. When there is no policy override, the commands use the optional checkout policy and built-in defaults described above. Explicitly enabled prose NER requires its dependencies and model files to be available locally.

| Exit code | Meaning |
|---|---|
| `0` | Scan completed with decision `allow`, or sanitization succeeded. |
| `1` | Scan found data to redact. Reserved for a future policy block in `sanitize`. |
| `2` | Usage, configuration, policy, or execution error. |
| `3` | Input cannot be read, is unsupported, or exceeds the size limit. |

`scan --json` writes a single schema v1 report for a completed scan or a scan-time error. Usage and policy-loading errors write a diagnostic to stderr. Here is a report for one detection on line 2.

```json
{
  "schema_version": 1,
  "status": "completed",
  "decision": "redact",
  "summary": {
    "inputs_scanned": 1,
    "inputs_failed": 0,
    "findings": 1,
    "truncated": false
  },
  "findings": [
    {"input_id": "input-1", "category": "EMAIL_ADDRESS", "action": "redact", "line": 2}
  ],
  "errors": []
}
```

With zero detections, the decision is `allow`. A scan-time error sets `status` to `error` and `decision` to `indeterminate`. Its `errors` array contains a fixed `input_id`, a stable `code`, and a diagnostic `message`. Error codes are `input_too_large`, `invalid_utf8`, `unsupported_file_type`, `symlink_rejected`, `unreadable_input`, and `internal_error`. Reports omit source paths and matched values. The findings array shows up to 10,000 entries. The summary retains the full count and sets `truncated` when entries are omitted.

`sanitize` applies every resolved detection and buffers the result before writing it to stdout. Usage, policy, input, and scanning errors produce a diagnostic on stderr and leave stdout empty. The commands process the supplied text as plain text, so sanitization can change the syntax of structured files. Their coverage depends on the configured detectors and is limited to the supplied input. See the [standalone scanner trust boundary](docs/threat-model.md#standalone-local-scanner).

### Configuring ports and local paths

Runtime settings are separate from `dlp-policy.toml`. Create an optional `agent-dlp.toml` at the checkout root, or select a file with `DLP_CONFIG_FILE` or `agent-dlp --config-file PATH`. Individual settings resolve in this order from highest to lowest priority.

1. Global CLI flags before the command, such as `agent-dlp --proxy-port 18080 start` or `agent-dlp --routes-files PATH start`.
2. Environment variables `DLP_PROXY_PORT`, `DLP_VAULT_SCOPE`, `DLP_ROUTE_POLICY`, `DLP_ANTHROPIC_PORT`, `DLP_OPENAI_PORT`, `DLP_GOOGLE_PORT`, `DLP_STARTUP_TIMEOUT_SECONDS`, `DLP_SHUTDOWN_TIMEOUT_SECONDS`, `DLP_STATE_DIR`, `DLP_CA_DIR`, `DLP_ROUTES_FILES`, and `DLP_MODE`.
3. The selected TOML file. `--config-file` takes precedence over `DLP_CONFIG_FILE`.
4. Built-in defaults shown below. You can specify only the settings you want to change.

```toml
schema_version = 1
mode = "combined"

[proxy]
port = 8080
vault_scope = "session"
route_policy = "compatible"

[headroom]
anthropic_port = 8781
openai_port = 8782
google_port = 8783

[lifecycle]
startup_timeout_seconds = 120
shutdown_timeout_seconds = 11

[paths]
state_dir = "logs"
ca_dir = "~/.mitmproxy"
```

Ports in use for the selected mode must be distinct, and listeners bind to `127.0.0.1`. Timeout values are in seconds and must be positive and finite. Relative paths resolve from the checkout root. Keep custom state directories outside tracked files. The state directory holds service logs and DLP statistics and, when customized, the generated client CA bundle. The process registry and lock stay under the checkout's `logs/` directory so changing the state directory still leaves the running stack discoverable.

Use `agent-dlp config show` or `agent-dlp config show --json` to inspect effective settings. This output contains operational settings only. Use the same settings when starting the stack and launching an agent. For settings you share with the `safe-*` wrappers, use a TOML file or environment variables. Use `agent-dlp restart` to apply new settings to a running stack after finishing active agent sessions.

### Route coverage policy

Set `DLP_ROUTE_POLICY=strict` or use `agent-dlp --route-policy strict start` with a stopped stack. In combined and DLP-only modes, all hosts declared in the built-in routes and configured route packs are API hosts. Strict policy rejects unregistered paths on those hosts before forwarding. Registered routes still require supported HTTPS POST JSON requests. Strict policy also returns HTTP 422 when it detects sensitive data in a JSON key, a number, or a preserved protocol string. Separate sign-in hosts remain outside the inspection scope unless a route pack registers them. Compression-only mode leaves the policy inactive. [Request JSON field coverage](docs/request-field-coverage.md)

`agent-dlp status` reports the active policy when the stack is ready. `agent-dlp stats` reports allowed and blocked unmapped requests observed on API hosts, using counts only. Requests that bypass the proxy or pass through an unintercepted tunnel are outside those counters and the policy's enforcement scope. Network-wide enforcement requires separate egress controls.

### Route precedence

Routes match a normalized DNS host and the full request path before the query string. Built-in routes and route pack entries default to `priority = 0`. Set an integer `priority` on a route pack entry to override lower-priority matches or to provide a fallback below the built-ins. Pack and declaration order have no effect. Exact duplicate host and pattern pairs are rejected at configuration load even when their priorities differ.

If several rules share the highest priority, they must agree on backend, upstream override, original-path forwarding, Headroom path, and label settings. Equivalent rules are resolved by sorting their configured patterns lexicographically. Conflicting rules return HTTP 503 before forwarding in combined, compression-only, and DLP-only modes. Overlaps between distinct regular expressions are evaluated against the actual request path. Review any custom forwarding origins when approving a route pack.

Run `agent-dlp --routes-files routes.toml config explain-route api.openai.com /v1/responses` to check a route locally. The JSON result lists matching configured definitions in precedence order and shows the selection, if any. An ambiguous result exits with status 2. The diagnostic outputs configured patterns and settings. It omits the supplied request host, path, and query as input fields. Use a representative path without credentials when running the command.

## Installation from scratch

Use a Bash shell on Linux or macOS, or Git Bash on Windows. Install `uv` and make it available on `PATH`. The installer needs network access to download managed Python and packages. Select available loopback ports before installing if the defaults are occupied. The installer creates the environments for the selected mode, runs `test_dlp.py`, installs the wrappers and starts the stack. See the [installation and lifecycle qualification record](docs/qualification/p1-qualification.md) for results by platform and mode.

```bash
./install.sh --bin-dir "$PWD/.build/bin" --no-path-update
export PATH="$PWD/.build/bin:$PATH"
agent-dlp status
```

This sets PATH for the current shell. Add the dedicated wrapper directory to PATH in later sessions to keep using the commands. Running `./install.sh` with no flags uses the default wrapper directory and updates shell startup files and Windows User PATH as applicable. Reserve the wrapper directory for this checkout because installation rewrites the wrapper filenames.

Use `--no-start` to install before starting services, or `--no-wrappers` to manage the checkout using its runtime Python. `--with-quality` installs the development tools in `.venvs/quality`.

To migrate an existing checkout, rerun `./install.sh --recreate` with your usual wrapper options. Add `--with-quality` if you use the quality tools. The installer stops the managed stack, provisions fresh environments under `.venvs/` and refreshes the wrappers. Once the new installation works, the legacy `.venv`, `.headroom-venv` and `.quality-venv` directories can be retired.

For a DLP-only installation, set `mode = "dlp-only"` in `agent-dlp.toml` before running the installer. This installs the Python 3.12 DLP environment. Combined and compression-only installations also use the Python 3.11 Headroom environment.

To install the default combined mode manually:

```bash
uv venv --seed --python 3.12 --python-preference only-managed .venvs/runtime
uv venv --no-project --python 3.11 --python-preference only-managed .venvs/headroom

dlp_python=.venvs/runtime/bin/python
headroom_python=.venvs/headroom/bin/python
if [[ -x .venvs/runtime/Scripts/python.exe ]]; then
    dlp_python=.venvs/runtime/Scripts/python.exe
    headroom_python=.venvs/headroom/Scripts/python.exe
fi

# Default code-first stack (fast, zero ML dependencies; versions pinned in pyproject.toml):
uv pip sync --require-hashes --only-binary :all: --strict --python "$dlp_python" constraints/dlp.txt
uv pip sync --require-hashes --only-binary :all: --strict --python "$headroom_python" constraints/headroom.txt

"$dlp_python" test_dlp.py
bash ./install-wrappers.sh
bash ./agent-dlp.sh start
```

### Check readiness, recover, or remove the installation

Run `agent-dlp doctor` to check prerequisites and policy. Run `agent-dlp status --json` to inspect listener conflicts, service health and protection. After fixing a startup problem, run `agent-dlp restart` and check status again. Keep the selected mode when repairing its dependencies.

To rebuild an environment on the same revision, finish active sessions and run `./install.sh --recreate --no-start --no-wrappers`. If the checkout has a process registry, the installer stops the tracked services first and aborts if it cannot verify shutdown. Run `agent-dlp doctor`, then `agent-dlp start` and `agent-dlp status`. When changing revisions, follow the [upgrade and rollback procedure](docs/qualification/upgrade-rollback.md).

Removal is manual. Stop the stack with `agent-dlp stop` and check for `STOPPED`. Remove only the wrappers installed for this checkout, including the corresponding `.cmd` files on Windows. Remove PATH entries you added exclusively for those wrappers. With the stack stopped, you can remove the checkout's `.venvs/runtime`, `.venvs/headroom` and `.venvs/quality` directories. Keep your configuration, policy, route files and any logs you want to retain. The default CA directory may be shared with other mitmproxy installations. Handle any trust-store entries you added for this project separately.

## CA certificate

On its first start, mitmproxy generates a public certificate at `~/.mitmproxy/mitmproxy-ca-cert.pem`. The startup script creates `ca-bundle.pem` by combining the certificates from `certifi` with the local mitmproxy CA certificate. `safe-ai` configures the agent to use that bundle. Keep `mitmproxy-ca.pem` local because it contains the CA private key.

If a client on macOS or Linux requires the certificate in the system trust store, run the appropriate command manually.

**Ubuntu or Debian**

```bash
sudo install -m 0644 "$HOME/.mitmproxy/mitmproxy-ca-cert.pem" /usr/local/share/ca-certificates/ai-dlp-mitmproxy.crt && sudo update-ca-certificates
```

**macOS**

```bash
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$HOME/.mitmproxy/mitmproxy-ca-cert.pem"
```

## Testing and troubleshooting

### Doctor and synthetic protocol probe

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

### Local test suite

- `python test_dlp.py` runs transport, mock mitmproxy hook, canary/round-trip, clean-code false-positive corpus, custom policy, and ReDoS latency tests without loading ML models.
- `python test_dlp.py --transport-only` runs only transport and hook tests.
- `HF_HOME="$PWD/model-cache" HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 python test_dlp.py --with-prose-ner` additionally verifies the optional prose-only NER layer against cached models.
- Run `.venvs/runtime/bin/python test_integration.py` (or `.venvs/runtime/Scripts/python.exe test_integration.py` on Windows) with both runtime environments installed to test the local TLS proxy and Headroom using synthetic requests. The integration suite uses temporary state, loopback ports, and a mock provider.
- Run `.venvs/quality/bin/python quality_gate.py` (or `.venvs/quality/Scripts/python.exe quality_gate.py` on Windows) before committing to verify `unref`, Ruff (`E4,E7,E9,F,B,S,UP`), Radon (`CC <= 10`), Pyright (`pyproject.toml`), ShellCheck (`*.sh`), branch coverage (`>= 85%`), `AGENTS.md` exception-register sync, and sensitive-artifact hygiene. Pass `--audit` to additionally audit both installed runtimes and run optional `PSScriptAnalyzer`. See the [dependency audit](docs/dependency-audit.md) for CI profiles and open findings.
- Use `agent-dlp stats` or `./stats.sh` to see Headroom compression totals and the current DLP session's request, rejection, restoration, and scan metrics. `--watch [SECONDS]` refreshes the report. `--recent COUNT` defaults to eight events and accepts zero to hide them.
- Use `agent-dlp stats --json` or `python stack.py stats --json` for a single JSON document with envelope `schema_version: 1`. The DLP section reports the saved file's `stats_schema_version` (2 for new snapshots and 1 for legacy files). Disabled sections are null. A missing DLP file produces `"dlp": {"available": false}` in a DLP-enabled mode. A corrupt or unreadable file exits with status 1. Combining `--json` and `--watch` exits with status 2.
- DLP uptime and in-flight counts reflect the latest saved snapshot. The proxy resets the snapshot at startup and updates it after request processing and response or transport completion. Headroom statistics use live service probes with local logs as a fallback.

### Offline token and prompt-cache benchmark

Run `.venvs/runtime/bin/python -m benchmarks.token_cache` with both runtime environments installed. On Windows use `.venvs/runtime/Scripts/python.exe`. Add `--output path/to/report.json` to save the report. The benchmark launches isolated loopback stacks for DLP-only, compression-only, and combined modes and compares them with a direct loopback control. Each route gets the same four requests covering stable, growing, and edited context. The Headroom configuration matches the default stack profile, with Kompress and the Headroom response cache disabled.

- `original` measures the submitted prompt. `post_dlp` measures it after redaction and `post_compression` measures it as received by the provider stub after Headroom. `upstream` is available in all modes. A skipped stage is `null`.
- `tokens` counts lexical units in compact JSON for prompt-bearing fields. The estimator counts words and punctuation, attaches whitespace to the next unit, and excludes model and generation controls. `prefix` counts consecutive identical units shared with the previous request on the same route and stage. The first turn has no previous request. Provider tokenizers, cache thresholds, and retention can differ from this approximation.
- `net_reduction` and `compression_reduction` are fractional reductions relative to the original prompt and the Headroom input respectively. A negative value indicates growth and an empty baseline yields `null`. `latency_ms` is the full local request round trip, including connection setup.
- `stub_usage` checks normalization using fixed synthetic usage values. Missing fields stay `null`. Anthropic total input requires all three input categories. Cost and actual provider cache behavior require live usage and exact pricing. [OpenAI prompt caching](https://platform.openai.com/docs/guides/prompt-caching), [Anthropic prompt caching](https://platform.claude.com/docs/en/build-with-claude/prompt-caching), [Gemini generation usage](https://ai.google.dev/api/generate-content).

### Offline coding-task fidelity benchmark

Run `.venvs/runtime/bin/python -m benchmarks.coding_fidelity` with both runtime environments installed. On Windows use `.venvs/runtime/Scripts/python.exe`. Add `--output path/to/report.json` to save the report. The benchmark runs six versioned OpenAI Responses fixtures through the direct loopback control and all three proxy modes. It exits with status 1 if any fixture fails.

- Repair, refactor, and structured-edit tasks require exact edits to fixture files in a temporary workspace. Checks cover patch applicability, Python syntax and behavior, and preservation of untouched JSON fields.
- Code-explanation and log-diagnosis tasks require exact structured facts. The streamed tool-call fixture requires the expected tool name and exact restoration of a synthetic value split across argument deltas. Protected modes also check that the value was absent upstream.
- The report records fixed outcome labels, elapsed time, and stub usage where provided. The completion rate counts gradeable responses, the pass rate counts successful grades, and the timeout rate uses all attempted tasks. The invalid tool-call rate uses tool tasks only.

These fixtures measure transport and semantic fidelity for scripted responses. Evidence about model task success requires separate paired model trials.

The [performance regression qualification guide](docs/qualification/performance-regressions.md) documents the deterministic CI gate, versioned corpus baseline, and controlled timing comparison.

## Scope of protection

- The filter covers HTTPS POST requests with JSON payloads only for the hosts and paths listed in [the route registry](src/agent_dlp/proxy/routes.py). Unrecognized routes may pass through unfiltered. WebSocket traffic, traffic outside the proxy, and technical keys skipped during scanning fall outside the scope of protection.
- The SSE processor in `dlp/sse.py` reassembles chunked TCP frames **and** buffers partial `[REDACTED_...]` prefixes across consecutive SSE delta events for Anthropic (`text_delta`, `input_json_delta`, `thinking_delta`), OpenAI Chat Completions (`content`, `tool_calls`), OpenAI/Codex Responses (`output_text.delta`, `function_call_arguments.delta`), and Gemini / Cloud Code Assist (`candidates[].content.parts[].text`), including JSON-string escaping for streamed tool arguments.
- The [provider protocol compatibility matrix](docs/qualification/protocol-compatibility.md) lists tested routes, stream contracts, modes, and verification limits.
- Default mode relies on deterministic secret patterns, validated structured PII, and local policy rules. Share only the data the agent may need for the task.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, the branch and pull request workflow, commit conventions, and the quality gate.

## License

This repository's code is licensed under the [MIT License](LICENSE).

Default code-first mode does not load any ML models. If you opt into Layer 4 prose NER (`DLP_PROSE_NER=1`), third-party models downloaded at runtime are governed by their own licenses; the default cached English model (`Isotonic/deberta-v3-base_finetuned_ai4privacy_v2`) is licensed under **CC-BY-NC-4.0** (non-commercial use) and can be overridden via `DLP_PROSE_EN_MODEL` or `dlp-policy.toml`, while the default Polish model (`pczarnik/herbert-base-ner`) is licensed under **CC-BY-4.0**.

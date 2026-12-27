# User guide

[Documentation index](../README.md) · [Project overview](../../README.md)

## Running the stack

Follow [getting started](getting-started.md) once. For the checkout-local installation, run the following from the checkout root in each new Bash session.

```bash
export PATH="$PWD/.build/bin:$PATH"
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

Use `agent-dlp start` to start the stack without launching an agent. `agent-dlp run` supports `codex`, `claude`, and `opencode` by default (plus any agents registered in an external route pack). It waits for stack readiness and sets the loopback proxy and CA environment for the child. On Windows it can launch native executables and standard npm Node.js shims. For arguments that require avoiding the Windows batch-file quoting layer, run `-m agent_dlp` with the runtime Python as shown below.

## Operating modes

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

All three modes use the same mapped HTTPS JSON API routes for the agents listed above. The local mock-provider suite verifies representative JSON routes for OpenAI, Anthropic, and Gemini, plus OpenAI Responses SSE in each mode. See the [threat model](../security/threat-model.md#verified-coverage) for the platform and fixture limits.

## Using the agent-dlp skill

The [agent-dlp skill](../../skills/agent-dlp/SKILL.md) helps coding agents minimize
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

## Using runtime hooks

To add local pre-prompt, pre-tool, and post-tool checks without running the proxy or installing a CA, install opt-in runtime hooks for supported clients (`claude-code`, `codex`, `cursor`, `gemini-cli`; OpenCode has no native JSON hook loader and should be used with `agent-dlp run opencode`):

```bash
agent-dlp hooks install --runtime claude-code --mode enforce --dry-run
agent-dlp hooks install --runtime claude-code --mode enforce
agent-dlp hooks doctor --runtime claude-code
agent-dlp hooks status
agent-dlp hooks uninstall --runtime claude-code
```

Use `--mode monitor` to observe findings without blocking, `--mode enforce` to deny sensitive prompts, restricted paths, and sensitive tool arguments, or `--mode strict` on runtimes that support verified crash/timeout fail-closed blocking (`claude-code` only; `codex` and candidate runtimes refuse `strict`). Native hooks apply irreversible checks and never share raw secrets or `SessionVault` mappings on disk; when layered alongside a verified active `agent-dlp run` session, local file-write tools allow proxy-restored values verified by session HMAC proof while still denying new secrets, shell/MCP exfiltration, restricted paths, and hard blocks. See the [CLI hook reference](../reference/cli.md#agent-native-runtime-hooks) and [hook adapter compatibility](../reference/compatibility-policy.md#runtime-hook-adapters).

## Using the proxy with other clients

`agent-dlp run` is the recommended way to launch a coding agent. Other clients can also send requests through a running stack, for example a script that uses a provider SDK or a Gemini Developer API caller, which has no built-in launcher. Only requests to [registered routes](../reference/configuration.md#route-precedence) are inspected. Requests to other hosts and paths pass through without scanning.

Start the stack, then give the client the proxy address and the local CA bundle. These are the same variables that `agent-dlp run` sets for its child process. The CA bundle is `ca-bundle.pem` in the checkout root, or in your state directory if you set a custom `state_dir`. The default proxy port is `8080`.

```bash
agent-dlp start
export HTTPS_PROXY=http://127.0.0.1:8080
export NO_PROXY=localhost,127.0.0.1
export SSL_CERT_FILE="$HOME/agent-dlp-proxy/ca-bundle.pem"
export REQUESTS_CA_BUNDLE="$SSL_CERT_FILE" NODE_EXTRA_CA_CERTS="$SSL_CERT_FILE"
python my_script.py
```

From PowerShell:

```powershell
agent-dlp start
$env:HTTPS_PROXY = "http://127.0.0.1:8080"
$env:NO_PROXY = "localhost,127.0.0.1"
$env:SSL_CERT_FILE = "$HOME\agent-dlp-proxy\ca-bundle.pem"
$env:REQUESTS_CA_BUNDLE = $env:SSL_CERT_FILE
$env:NODE_EXTRA_CA_CERTS = $env:SSL_CERT_FILE
python my_script.py
```

Not every HTTP library reads these variables. To confirm that a client goes through the proxy, send a request with synthetic data and check that it appears in `agent-dlp stats`. This Gemini token-count request contains a synthetic email address and does not generate content:

```bash
curl -sS --proxy http://127.0.0.1:8080 --cacert "$SSL_CERT_FILE" \
  -H "x-goog-api-key: $GEMINI_API_KEY" -H "content-type: application/json" \
  -d '{"contents":[{"parts":[{"text":"Contact dev\u0040example.invalid"}]}]}' \
  https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:countTokens
agent-dlp stats
```

Pass the API key in a header rather than in the URL. The proxy matches routes on the path without the query string, but a key in a URL can end up in shell history and client logs.

### Placeholder scope for other clients

With the default `vault_scope = "session"`, `agent-dlp run` registers a local session token and passes it to the child as proxy credentials. A client you configure yourself has no session token, so the proxy gives each of its requests a separate, single-request scope:

- Detected values are masked, and placeholders are restored in the response to the same request.
- The same value can receive a different placeholder in each request, which reduces provider prompt-cache reuse.
- A placeholder that returns in a later response is not restored. This can happen with protocols that keep earlier turns on the server, such as OpenAI `previous_response_id` or Anthropic message threads. The client then sees the `[REDACTED_...]` placeholder instead of the original value.

Stateless clients that send their full history with every request work in session scope. For a stateful client, set `vault_scope = "shared"` in `agent-dlp.toml`, or use `agent-dlp --vault-scope shared restart`. All clients of the stack then share one vault for the lifetime of the stack. Placeholders stay stable and restore across requests, but they are no longer isolated between clients or launcher sessions. Use shared scope only when every local client of the stack belongs to you. See the [threat model](../security/threat-model.md) for the security boundary.


## Review a session

Use `agent-dlp stats --watch` for live stack statistics, or the [session report option](../reference/cli.md#session-reports) for a JSON report after an agent exits. See [configuration](../reference/configuration.md) for mode, port and policy settings.

## Advanced installation

Running `bash ./install.sh` without flags installs launchers into `~/bin` by default and can update shell profiles and Windows User PATH. To refresh existing launchers, use `bash ./install-wrappers.sh --bin-dir /path --no-path-update`. Use a dedicated directory for each checkout. [Legacy launcher reference](../reference/cli.md#command-behavior-and-legacy-wrappers).

Use `--no-start` to install before starting services, or `--no-wrappers` to manage the checkout using its runtime Python. `--with-quality` installs the development tools in `.venvs/quality`.

To migrate an existing checkout, rerun `./install.sh --recreate` with your usual wrapper options. Add `--with-quality` if you use the quality tools. The installer stops the managed stack, provisions fresh environments under `.venvs/` and refreshes the wrappers. Once the new installation works, the legacy `.venv`, `.headroom-venv` and `.quality-venv` directories can be retired.

For a DLP-only installation, set `mode = "dlp-only"` in `agent-dlp.toml` before running the installer. This installs the Python 3.12 DLP environment. Combined and compression-only installations also install the isolated Python 3.12 Headroom environment.

To install the default combined mode manually:

```bash
uv venv --seed --python 3.12 --python-preference only-managed .venvs/runtime
uv venv --no-project --python 3.12 --python-preference only-managed .venvs/headroom

dlp_python=.venvs/runtime/bin/python
headroom_python=.venvs/headroom/bin/python
if [[ -x .venvs/runtime/Scripts/python.exe ]]; then
    dlp_python=.venvs/runtime/Scripts/python.exe
    headroom_python=.venvs/headroom/Scripts/python.exe
fi

uv pip sync --require-hashes --only-binary :all: --strict --python "$dlp_python" constraints/dlp.txt
uv pip install --offline --no-deps --python "$dlp_python" -e "$PWD"
uv pip sync --require-hashes --only-binary :all: --strict --python "$headroom_python" constraints/headroom.txt

"$dlp_python" -m tests.test_dlp
bash ./install-wrappers.sh
bash ./agent-dlp.sh start
```

For direct Windows PowerShell launches after installation, see the [CLI reference](../reference/cli.md#command-behavior-and-legacy-wrappers).

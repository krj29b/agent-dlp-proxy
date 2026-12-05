# User guide

[Documentation index](../README.md) · [Project overview](../../README.md)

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


## Review a session

Use `agent-dlp stats --watch` for live stack statistics, or the [session report option](../reference/cli.md#session-reports) for a JSON report after an agent exits. See [configuration](../reference/configuration.md) for mode, port and policy settings.

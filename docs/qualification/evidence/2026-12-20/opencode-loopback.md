# OpenCode 2.4.5 with a scripted Responses provider

On 2026-12-20 the installed Linux x64 client completed two independent
comparisons on `3ff9e0eadff7b2be9c9062f300df1d63ebaa4471`. The provider
scripted the tool choice and answers. The test measures client and proxy
behavior. It provides no evidence about model quality, cost or live API
compatibility.

| Mode | Completed sessions | Provider POSTs | Canary at provider after read | Correct client answers | Flow errors | Disconnects before terminal |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| Direct | 2/2 | 6 | Synthetic original | 4/4 | N/A | N/A |
| DLP-only | 2/2 | 6 | Placeholder only | 4/4 | 0 | 0 |
| Combined | 2/2 | 6 | Placeholder only | 4/4 | 2 | 0 |

Each protected session recorded three SSE responses, ten placeholder
restorations across deltas and snapshots, zero mapping misses and zero
restoration fallbacks. No extra POST reached the fixture. The comparison
does not count attempts that failed before reaching the provider.

## Repeat the comparison

Run the [Docker probe](../../../development/dockerized-tests.md#opencode-file-read-and-follow-up)
twice to repeat both comparisons. Each invocation also runs two timing controls.

1. Use a disposable Linux x64 container with only loopback, a read-only
   root, an unprivileged user and temporary storage. Use OpenCode 2.4.5,
   mitmproxy 12.3.2 and headroom-ai 0.45.0. Start with a fresh home and
   workspace for each mode. Disable updates and model discovery. Use
   fixture credentials and allow only the read tool.
2. Use [the integration fixture](../../../../tests/test_integration.py)
   with a scripted responder. Point the direct client at the HTTP
   loopback provider. For protected runs use strict routing, the fixture
   CA, an authenticated proxy session and the built-in OpenAI Responses
   route. Keep the same proxy session for both turns. Configure
   `openai/gpt-4.1-mini` locally as a fixture label.
3. Put the fixture canary in a single file. Run `opencode --standalone run`
   with JSON output and a fixed title. Return a streamed `read` function
   call with the file's absolute path in the `path` argument. Complete
   the arguments, output item and response. Check the next POST for
   the tool result and echo the observed value in an output text delta
   and final snapshots. End with `response.completed`.
4. Use `--continue` for the second turn and repeat the echo without a
   second tool call. Check the session ID in memory, both answer markers,
   the exact restored value, the three POSTs to `/v1/responses` and the
   transport and restoration counters. Repeat with fresh state.

## Combined-mode finding

Each comparison recorded one flow error per combined session with chunked
HTTP/1.1 framing. A separate diagnostic replay inspected the first tool-call
stream in the integration addon's error hook before cleanup. The client
disconnected with the SSE parser's terminal flag already set. The read and
follow-up both succeeded.

To isolate the timing, the fixture sent the same SSE events with HTTP/1.1
chunked framing and varied only when it sent the zero-length HTTP chunk.
Each cell counts client disconnects after the terminal event across three
requests in one session.

| Mode | HTTP end sent with last data | HTTP end delayed one second |
| --- | ---: | ---: |
| DLP-only | 0/3 | 3/3 |
| Combined | 1/3 | 3/3 |

OpenCode can close the connection after receiving `response.completed`
while the proxy is still waiting for HTTP framing to finish. Delaying the
last chunk reproduced this even without Headroom. The exact counts depend
on timing. All four sessions completed both answers with zero premature
disconnects or restoration fallbacks. Keep counting transport errors and
check the terminal flag, cleanup and client answers before classifying a
failure. These observations cover Responses SSE only.

## Windows route check

On Windows, OpenCode 2.4.5 listed `openai/gpt-6.3-astra`. With the existing
login and no API key in the launch environment, the standalone client
requested model discovery at `api.openai.com/v1/models` and attempted a
POST to `api.openai.com/v1/responses`. The local guard rejected both
before forwarding because the selected test route was
`chatgpt.com/backend-api/codex/responses`. The login connection to
`auth.openai.com` used a separate TLS tunnel.

This observation identifies the route for this client configuration.
It establishes neither billing behavior nor successful provider access.
Check the requested host and path before selecting a route pack.

## Free-tier live attempt

On 2026-12-20 OpenCode 2.4.5 on Windows selected
`opencode/deepseek-v4.1-flash-free` at
`https://opencode.ai/inference/openai/v1/chat/completions`.
[OpenCode's model list](https://opencode.ai/docs/console/models/#free-models)
describes the free offer as temporary.

The direct control used a temporary profile and a local request guard with
masking and compression disabled. The guard allowed only streaming POSTs
for the selected free model at the exact endpoint. The first two attempts
returned HTTP 429 before the client read the synthetic file. After the
second response's 4,143-second cooldown, a third attempt also returned
HTTP 429 with a 4,458-second retry interval. The fourth request, after
that interval, returned HTTP 429 with a further 3,774-second retry interval.
No tool output reached the provider. The protected live runs did not start.
Eight requests remained under the 12-request cap, fewer than the nine
needed for a full comparison.

The [gateway regression](../../../../tests/test_integration.py) exercised
the following operator route on loopback in DLP-only and combined modes.
The mock gateway received the original path and a placeholder in the tool
result. The default provider received no traffic. The client reconstructed
the expected Chat Completions SSE text and tool arguments.

```toml
schema_version = 1
[[routes]]
host = "opencode.ai"
path_pattern = "/inference/openai/v1/chat/completions"
backend = "openai"
forward_base_url = "https://opencode.ai"
forward_original_path = true
headroom_path = "/v1/chat/completions"
label_mode = "exact"
```

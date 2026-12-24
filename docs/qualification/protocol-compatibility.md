# Provider protocol compatibility

The offline matrix covers HTTP JSON and server-sent events (SSE) through mitmproxy 12.3.1 and Headroom 0.45.0 with synthetic provider transcripts, revision 2. It exercises DLP-only, compression-only, and combined modes. DLP-only uses a local TLS origin. Headroom modes use local upstream stubs. The test client sends HTTP/1.1 through a CONNECT tunnel. The model identifiers are fixture inputs, and no live providers or installed coding-agent versions were exercised.

| Intended client or route | API fixture | JSON | SSE contract |
| --- | --- | --- | --- |
| Codex with an OpenAI API key | `/v1/responses`, `gpt-4o` | Generation response | Interleaved text and function-argument deltas where one item completes (`done` + `output_item.done`) while another holds a partial placeholder, final snapshots, `response.completed` with usage |
| OpenAI-compatible API-key caller | `/v1/chat/completions`, `gpt-4o` | Generation response | Text and tool-call deltas, `tool_calls` finish reason, usage chunk and `[DONE]` |
| Claude Code with an Anthropic API key | `/v1/messages`, `2023-06-01`, `claude-sonnet-4-5` | Generation response | Text and partial tool JSON blocks, input and output usage, `message_stop` |
| Gemini Developer API caller | `/v1beta/models/gemini-2.5-flash:generateContent` and `:streamGenerateContent?alt=sse` | Generation response | Candidate text, structured function arguments, `STOP` finish reason and usage metadata |

Offline qualification on 2026-12-01 checks status, content type, event order and shape, reconstructed text and tool arguments, exact Unicode, scoped per-item/per-part completion, and canary behavior at the upstream boundary. The SSE unit suite replays the same transcripts at multiple byte offsets under LF and CRLF framing. Existing integration fixtures cover malformed responses, stalls, client disconnects, and concurrent request cleanup. [OpenAI Responses streaming](https://platform.openai.com/docs/api-reference/responses-streaming) · [OpenAI Chat API](https://platform.openai.com/docs/api-reference/chat-streaming) · [Anthropic Messages streaming](https://platform.claude.com/docs/en/build-with-claude/streaming) · [Gemini generation API](https://ai.google.dev/api/generate-content)

Route matching also recognizes Anthropic `/v1/messages/count_tokens`, OpenAI `/v1/responses/compact`, and Gemini `:countTokens`. Those endpoints, Gemini `/v1` streaming, vendor-specific gateway behavior, HTTP/2, and WebSockets are outside this end-to-end transcript matrix. See the route registry and threat model for supported deployment boundaries.

## Installed OpenCode with a loopback provider

The [2026-12-24 repeat](evidence/2026-12-24/proxy-qualification.md#opencode-stream-completion) verified the new disconnect counters in both protected modes across immediate and delayed HTTP completion. All 14 scripted sessions passed, including the direct controls.

On 2026-12-20, OpenCode 2.4.5 on Linux x64 completed a file read and a
same-session follow-up twice in each mode on proxy revision `3ff9e0e`.
The [qualification record](evidence/2026-12-20/opencode-loopback.md)
covers a scripted Responses provider, mitmproxy 12.3.2 and Headroom 0.45.0.
Combined mode recorded a flow error in each run. Delaying the final
HTTP chunk also reproduced post-terminal closes in DLP-only mode.
Both answers arrived intact in every timing control. Live OpenAI
compatibility remains unverified. A separate [Windows route check](evidence/2026-12-20/opencode-loopback.md#windows-route-check)
observed the installed client selecting the built-in OpenAI Responses route.

On 2026-12-20 the Windows client also reached the [OpenCode free-tier endpoint](evidence/2026-12-20/opencode-loopback.md#free-tier-live-attempt).
Four direct attempts returned HTTP 429 before tool use, including two
retries after the advertised cooldowns. Both protected modes passed
the loopback gateway regression. Live free-tier qualification remains open.

## Protected SSE failures

The proxy validates completion even when a request has no new placeholders. The Messages API uses `message_stop`, Chat Completions uses `[DONE]`, Responses accepts a terminal response event or the compatibility `[DONE]` sentinel, and Gemini tracks finish reasons across observed candidates. A provider error also ends a stream. OpenAI-compatible custom paths with no identifiable API use the generic completion rules.

On malformed JSON, incomplete framing, a missing terminal event, overflow, or a restoration failure, previously emitted complete events may already be visible. The client must discard the partial result. The stream emits one error and suppresses subsequent output. Messages and Responses receive an SSE `error` event. Chat Completions receives a data frame with an `error` object, and Gemini receives a data frame with a Google-style `error` object. Buffered SSE failures replace the entire body with HTTP 502. Fixed reason codes distinguish `malformed_stream`, `restoration_limit`, and `restoration_failed`.

## Compressed bodies

Mapped requests and protected buffered JSON and SSE responses accept one gzip member, one zlib-wrapped deflate stream, or one zstd frame per body. Both the encoded body and its decoded content must fit the 8 MiB limit. A second member or frame, padding, or any other trailing bytes cause the whole body to be rejected.

Malformed, truncated, or trailing compressed request data returns HTTP 422 with a fixed reason. Unsupported request encodings return 415 and oversized requests return 413. A protected buffered response that fails decoding returns a local HTTP 502 with a fixed error code.

## Updating the matrix

Record the provider documentation, endpoint, client and dependency versions where available, and the observed behavior in the change record. Reproduce the smallest case with synthetic data in `benchmarks/protocol_fixtures.py` or the existing transport tests. Include the ordering, metadata, termination, and channel assertions affected by the change. Update the fixture revision and matrix with the mode, date, and verification method when the fixture contract changes.

Run `python -m unittest test_dlp.CrossEventSseTests` and `python test_integration.py FullStackTests.test_provider_stream_protocols_in_all_modes` using the runtime virtual environment. Both checks also run through the existing CI suites.

## Live diagnostics scope

A future live smoke run would need explicit approval for the exact endpoint, model, synthetic workload, request count, and spending cap. It would run independently of the loopback doctor probe. A report may retain versions, fixed case IDs, event types, status codes, and aggregate counts or timings. Prompts, response bodies, credentials, and restoration mappings stay out of retained diagnostics. Live checks are currently unverified.

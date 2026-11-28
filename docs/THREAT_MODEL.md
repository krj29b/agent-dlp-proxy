# Threat model

The proxy reduces accidental disclosure when a coding agent sends data to a model provider. Protection depends on the agent using the local proxy, the request matching a supported route, and the scanner recognizing the sensitive data.

## Data flow and trust boundaries

1. The agent sends a supported request through the loopback mitmproxy listener and trusts the local interception CA. The proxy holds the CA private key and processes the original request in memory.
2. The addon scans eligible JSON fields using deterministic secret and PII detectors, local policy, and optional prose NER. It substitutes placeholders and holds the restoration mapping under the flow ID.
3. The addon forwards the sanitized JSON to a local Headroom backend. Headroom compresses the request and sends it to the provider. Headroom and the provider can see the data that remains after scanning. Provider authentication headers are outside the JSON scanning scope.
4. The addon uses the mapping to restore supported JSON or SSE response fields locally before returning them to the agent. Response and error hooks remove the mapping from the addon. SSE processing uses the same flow's mapping during the stream.

The normal launcher binds mitmproxy and Headroom to loopback. It trusts the local account, machine, runtime dependencies, model files, and interception CA. The CA directory defaults to `~/.mitmproxy` and can be selected through runtime configuration, including `DLP_CA_DIR`. The launcher builds a client trust bundle from certifi's roots and the local CA certificate. The original request, policy file, provider credentials, CA private key, restoration mapping, restored response, and local diagnostics can all contain sensitive material. Restored values may enter agent history or tool output after the response returns to the agent. Traffic that goes directly to Headroom or a provider is outside the DLP boundary. [Runtime settings](../README.md#configuring-ports-and-local-paths)

## Coverage and failure behavior

The endpoint table in [dlp_headroom_addon.py](../dlp_headroom_addon.py) is the source of truth. It maps Anthropic Messages and token counting, OpenAI Chat Completions and Responses, ChatGPT/Codex Responses, and Google Gemini and Cloud Code generation and token counting. Mapped requests require HTTPS POST on port 443 with a buffered, uncompressed JSON object and no trailers. The scanner examines eligible JSON string values. HTTP headers, cookies, URL parameters, JSON keys, and fields skipped by the scanner are outside that scope. The addon leaves unmapped requests outside DLP processing. The normal launcher's host filter also leaves connections to other hosts outside interception.

Invalid policy configuration prevents stack startup. A mapped request received before the scanner is ready receives a local 503. A request on a mapped route with an unsupported method, transport, media type, content encoding, or trailers receives a local 415. Original or sanitized bodies over 8 MiB receive a local 413. The original size is checked after mitmproxy buffers the request and before JSON decoding. The request-processing guard returns a local 422 on errors it catches while decoding, sanitizing, or preparing the request for forwarding. If the request hook is cancelled while scanning, the proxy discards any mapping the worker returns after cancellation.

After sanitization, the proxy routes the request exclusively to the configured loopback Headroom backend. If the backend connection fails, mitmproxy reports the connection failure and the addon clears the request mapping. HTTP-layer and loopback integration tests verify this behavior during an OpenAI backend outage.

Detectors can miss unfamiliar or encoded values and can redact benign text. Local policy and optional prose NER change the detection scope. This proxy provides no comprehensive enforcement guarantee against deliberate exfiltration or a compromised local account, machine, or dependency.

## Local diagnostics and verification

The stack writes service logs and DLP statistics locally. Service logs are opened afresh at each launch and remain on disk after shutdown. Statistics contain counts, timestamps, fixed route labels, redaction categories, and up to 15 recent events with up to eight placeholder identifiers each. The addon replaces the statistics snapshot atomically and reports a generic warning at most once per process when statistics fail. The scanner can become ready and process or reject traffic during a statistics failure. Tests check that synthetic sensitive values stay out of statistics, service logs, and local processing errors. The stack keeps mitmdump flow detail disabled and runs Headroom in stateless mode with caching and telemetry disabled. Treat dependency diagnostics as local data. See the [runtime dependency audit](DEPENDENCY_AUDIT.md) for coverage and current findings.

Restoration mappings stay in memory and are scoped to individual flows. The scanner limits each request to 8,192 distinct mappings. Its in-memory detection cache is limited to 1,024 entries and stores digests, offsets, and categories. These limits apply to the scanner and per-flow processing. Aggregate memory also depends on the number of active flows and mitmproxy's request buffering. The timeout fixture verifies cleanup for an upstream stall before response headers. An active stream can retain its mapping until the stream ends or the transport signals an error.

## Verified coverage

The local mock-provider suite exercises mitmproxy and Headroom together. It covers JSON round trips for OpenAI Chat Completions and Responses, Codex, Anthropic Messages, Gemini, and Cloud Code. Full-stack SSE coverage exercises OpenAI Responses text and escaped tool arguments. Other provider-specific SSE formats have parser fixtures. Compact and token-count routes, real provider responses, and real agent versions are outside the full-stack fixture coverage. The full-stack suite has passed locally on Windows and has an Ubuntu CI job. macOS and Linux ARM are outside that full-stack matrix.

| P0 invariant | Regression or review evidence |
| --- | --- |
| INV-01 · Sanitize before forwarding | The HTTP-layer tests capture the sanitized outgoing body and zero outgoing requests when processing fails. The full-stack test checks that malformed input and backend loss cause no provider request. [HTTP-layer tests](../test_dlp.py#L615), [integration tests](../test_integration.py#L374) |
| INV-02 · Invalid policy blocks readiness | `test_invalid_policy_prevents_stack_and_addon_readiness` checks both startup entry points. `test_invalid_policy_prevents_partial_stack_readiness` exercises the running stack. [Policy test](../test_dlp.py#L1258), [integration test](../test_integration.py#L468) |
| INV-03 · Compression receives sanitized content | `test_streaming_parallel_and_telemetry_failure` checks both the addon-to-Headroom and Headroom-to-provider boundaries for synthetic canaries and matching placeholder IDs. [Integration test](../test_integration.py#L405) |
| INV-04 · Restore within the corresponding flow | `test_streaming_parallel_and_telemetry_failure` verifies that two simultaneous streams each restore their own canary in text and structured tool arguments. [Integration test](../test_integration.py#L405) |
| INV-05 · Telemetry failures preserve decisions | `test_unwritable_stats_keep_scanner_ready_and_decisions_intact` verifies startup, protected forwarding, and rejection with unwritable statistics. [Hook test](../test_dlp.py#L710) |
| INV-06 · Diagnostics exclude sensitive values and mappings | Statistics tests verify counts and placeholder metadata using synthetic values. Full-stack tests check statistics, service logs, and error responses for raw synthetic canaries. [Statistics tests](../test_dlp.py#L375), [integration tests](../test_integration.py#L374) |
| INV-07 · Describe unsupported traffic accurately | `test_classify_request_distinguishes_unmapped_and_rejected` verifies the outcome boundary documented above and summarized in the README. [Classification test](../test_dlp.py#L545), [README](../README.md#protection-boundary) |
| INV-08 · Bound per-flow state and clean up | Hook and SSE tests cover request limits, scan cancellation, and bounded pending state. Full-stack fixtures cover success, backend loss, malformed responses, client disconnects, and an upstream timeout. The per-flow and aggregate limits are described above. [Cancellation test](../test_dlp.py#L663), [SSE bounds test](../test_dlp.py#L1175), [full-stack tests](../test_integration.py#L353) |

See the [security policy](../SECURITY.md) for vulnerability reporting.

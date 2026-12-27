# Configuration reference

[Documentation index](../README.md) · [Project overview](../../README.md)

## Customizing local policy

Copy `dlp-policy.example.toml` to `dlp-policy.toml` (gitignored) or set `DLP_POLICY_FILE` to a custom path. Relative environment paths resolve from the repository root. The Python API can select a file explicitly with `load_policy(path)`, which takes precedence over the environment. Without `DLP_POLICY_FILE`, the proxy and the local commands use the optional `dlp_policy_file` key under `[paths]` in the runtime TOML.

When `DLP_POLICY_FILE` is unset or blank, the proxy reads the repository's optional `dlp-policy.toml` and uses built-in defaults if that file is absent. A missing explicit file, unreadable file, or invalid policy prevents startup. Policies must be UTF-8 TOML of at most 256 KiB and use the keys in the example. Policy and runtime configuration validation aggregates up to 16 field-level errors per load without echoing raw values or unknown key names. Deny terms are literal strings, internal domains are literal ASCII DNS suffixes, and the prose NER threshold must be between 0 and 1.

Set `scan_normalized_values = true` or `DLP_SCAN_NORMALIZED_VALUES=1` to inspect an additional Unicode view for secrets, structured PII, deny terms and internal domains. The default is off. The environment setting overrides the validated policy and accepts the same boolean values as encoded scanning. This view removes U+200B, U+200C, U+200D, U+2060 and U+FEFF before applying NFKC. Masking and restoration use original text. Joiners can be meaningful in natural language and emoji, so test representative multilingual inputs before enabling this option.

Each request allows 2 MiB of non-ASCII input strings and 4 MiB of output in UTF-8, plus 8 MiB of logical offset data. ASCII strings bypass normalization. Each inspected string may expand to the larger of 256 bytes and four times its input size, subject to the request limit. Overlong combining runs, unverifiable projections and budget exhaustion stop inspection. The proxy rejects incomplete requests with HTTP 422. Local sanitization withholds output. Hooks follow their configured error mode. See [ADR-008](../development/adr/ADR-008-unicode-normalization.md).

The `scan_encoded_values` toggle (default `false`) enables bounded single-level decode-and-rescan of base64/base64url/hex values and encoded-form matching of `deny_terms` and `block_terms` at least 8 UTF-8 bytes long, and can be overridden with `DLP_SCAN_ENCODED_VALUES` (`1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`). The prose NER environment variables override their corresponding TOML settings after validation. Boolean overrides accept `1`, `true`, `yes`, `on`, `0`, `false`, `no`, and `off` (case-insensitive). Blank boolean overrides use the TOML setting. **Unsupported profile:** Prose NER remains in source but is excluded from the qualified release. The setting `DLP_PROSE_NER=1` is retained for source-level development only; it is not a supported installation option. See the [dependency audit](../security/dependency-audit.md).

Two opt-in hard-blocking controls let operators fail closed locally instead of forwarding redacted prompts or uninspected images:

- `[block_terms]` accepts the same category-to-string-array table shape as `[deny_terms]`, but matches reject the entire request locally with HTTP `403` (`policy_blocked`) before forwarding or committing vault mappings. Block matches take precedence over redaction (`PRIO_BLOCK > PRIO_SECRET`) and are also evaluated under recognized `SECRET_KEYS` fields and active normalized/encoded layers.
- `media_images = "allow" | "block"` (default `"allow"`) can be overridden with `DLP_MEDIA_IMAGES` (case-insensitive; blank uses the TOML setting). When set to `"block"`, inline and referenced image blocks across Anthropic (`type: "image"` / `image/*` source), OpenAI Chat Completions (`image_url`), OpenAI Responses (`input_image`), Gemini (`inlineData`/`inline_data`/`fileData`/`file_data` with `image/*`), `b64_json`, and inline `data:image/` URIs return HTTP `403` (`media_blocked`) before forwarding. Tool JSON schemas that declare an `image_url` parameter are not blocked.

Both `[block_terms]` and `media_images` (including `DLP_MEDIA_IMAGES`) are included in `Policy.fingerprint()`, so editing them while a stack is running triggers `DEGRADED (CONFIG_MISMATCH)` until you run `agent-dlp restart`. Invalid values fail closed at startup without echoing the raw value.

You can override the default prose NER models with any HuggingFace token-classification model (including commercial-friendly Apache-2.0/MIT models) via `DLP_PROSE_EN_MODEL` / `DLP_PROSE_PL_MODEL` or `[prose_ner]` in `dlp-policy.toml`.

## Configuring ports and local paths

Runtime settings are separate from `dlp-policy.toml`. Create an optional `agent-dlp.toml` at the checkout root, or select a file with `DLP_CONFIG_FILE` or `agent-dlp --config-file PATH`. Individual settings resolve in this order from highest to lowest priority.

1. Global CLI flags before the command, such as `agent-dlp --proxy-port 18080 start` or `agent-dlp --routes-files PATH start`.
2. Environment variables `DLP_PROXY_PORT`, `DLP_VAULT_SCOPE`, `DLP_ROUTE_POLICY`, `DLP_UPSTREAM_PROXY`, `DLP_ANTHROPIC_PORT`, `DLP_OPENAI_PORT`, `DLP_GOOGLE_PORT`, `DLP_STARTUP_TIMEOUT_SECONDS`, `DLP_SHUTDOWN_TIMEOUT_SECONDS`, `DLP_EVENT_LOG`, `DLP_STATE_DIR`, `DLP_CA_DIR`, `DLP_ROUTES_FILES`, `DLP_EXTRA_CA_BUNDLE`, and `DLP_MODE`.
3. The selected TOML file. `--config-file` takes precedence over `DLP_CONFIG_FILE`.
4. Built-in defaults shown below. You can specify only the settings you want to change.

```toml
schema_version = 1
mode = "combined"

[proxy]
port = 8080
vault_scope = "session"
route_policy = "compatible"
# Optional credential-free upstream corporate proxy (http://host:port or https://host:port):
# upstream_proxy = "http://egress.corp:3128"

[headroom]
anthropic_port = 8781
openai_port = 8782
google_port = 8783

[lifecycle]
startup_timeout_seconds = 120
shutdown_timeout_seconds = 11

[observability]
event_log = false

[paths]
state_dir = "logs"
ca_dir = "~/.mitmproxy"
# Optional extra PEM CA bundle merged for corporate TLS interception proxies:
# extra_ca_bundle = "/etc/ssl/corp-ca.pem"
```

When launching agents via `agent-dlp run`, existing `NO_PROXY` / `no_proxy` entries are preserved alongside `localhost,127.0.0.1`, and valid PEM certificate files referenced by `paths.extra_ca_bundle` or caller CA environment variables (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CODEX_CA_CERTIFICATE`) are merged into the generated CA bundle (files containing private keys are rejected). When `proxy.upstream_proxy` is set, Headroom forwards provider traffic through it (`HTTP_PROXY`/`HTTPS_PROXY`), `dlp-only` runs `mitmdump --mode upstream:...`, and `combined`/`compression-only` routes non-loopback `mitmdump` connections via the upstream proxy while keeping loopback Headroom hops direct.

Ports in use for the selected mode must be distinct, and listeners bind to `127.0.0.1`. Timeout values are in seconds and must be positive and finite. Relative paths resolve from the checkout root. Keep custom state directories outside tracked files. The state directory holds service logs and DLP statistics and, when customized, the generated client CA bundle. The process registry and lock stay under the checkout's `logs/` directory so changing the state directory still leaves the running stack discoverable.

Use `agent-dlp config show` or `agent-dlp config show --json` to inspect effective settings. This output contains operational settings only. Use the same settings when starting the stack and launching an agent. For settings you share with the `safe-*` wrappers, use a TOML file or environment variables. Use `agent-dlp restart` to apply new settings to a running stack after finishing active agent sessions.

## Route coverage policy

Set `DLP_ROUTE_POLICY=strict` or use `agent-dlp --route-policy strict start` with a stopped stack. In combined and DLP-only modes, all hosts declared in the built-in routes and configured route packs are API hosts. Strict policy rejects unregistered paths on those hosts before forwarding. Registered routes still require supported HTTPS POST JSON requests. Strict policy also returns HTTP 422 when it detects sensitive data in a JSON key, a number, or a preserved protocol string. Separate sign-in hosts remain outside the inspection scope unless a route pack registers them. Compression-only mode leaves the policy inactive. [Request JSON field coverage](request-field-coverage.md)

`agent-dlp status` reports the active policy when the stack is ready. `agent-dlp stats` reports allowed and blocked unmapped requests observed on API hosts, using counts only. Requests that bypass the proxy or pass through an unintercepted tunnel are outside those counters and the policy's enforcement scope. Network-wide enforcement requires separate egress controls.

## Route precedence

Routes match a normalized DNS host and the full request path before the query string. Built-in routes and route pack entries default to `priority = 0`. Set an integer `priority` on a route pack entry to override lower-priority matches or to provide a fallback below the built-ins. Pack and declaration order have no effect. Exact duplicate host and pattern pairs are rejected at configuration load even when their priorities differ.

If several rules share the highest priority, they must agree on backend, upstream override, original-path forwarding, Headroom path, and label settings. Equivalent rules are resolved by sorting their configured patterns lexicographically. Conflicting rules return HTTP 503 before forwarding in combined, compression-only, and DLP-only modes. Overlaps between distinct regular expressions are evaluated against the actual request path. Review any custom forwarding origins when approving a route pack.

## Route path patterns

A `path_pattern` is a Python regular expression matched against the whole path. Configuration load accepts only patterns whose matching time stays linear in the path length:

- Repeat (`*`, `+`, `{m,n}`) only a single character, character class, or `\d`, `\w`, `\s` escape. Follow it with a required literal character it cannot match, or end the pattern there. For example, `/deployments/[^/]+/chat` and `/v1/responses.*` are accepted, but `/.+/chat` and `/(a+)+` are not.
- Make a group optional with `?`. Groups cannot be repeated.
- Use plain, non-capturing (`(?:...)`), or named (`(?P<name>...)`) groups. Lookarounds, backreferences, inline flags, `^`, and escapes such as `\b` are rejected. `$` is allowed only as the final character.
- Alternatives and optional parts are limited to 256 combinations per pattern.

On a registered host, the proxy matches at most 2,048 path characters, excluding the query string. A longer path is rejected with HTTP 414 and reason `path_length` instead of being treated as unmapped.

Run `agent-dlp --routes-files routes.toml config explain-route api.openai.com /v1/responses` to check a route locally. The JSON result lists matching configured definitions in precedence order and shows the selection, if any. An `ambiguous` or `path_too_long` result exits with status 2. The diagnostic outputs configured patterns and settings. It omits the supplied request host, path, and query as input fields. Use a representative path without credentials when running the command.


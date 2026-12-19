# Detection and protection scope

[Documentation index](../README.md) · [Project overview](../../README.md)

## Protection Layers

The scanner in `src/agent_dlp/dlp/` uses Python 3.12+'s standard library for its default layers (instant startup, no ML dependencies required):

1. **Layer 1 — Code-aware secrets (`dlp/secrets.py`)**: PEM private keys, provider-prefixed API tokens (OpenAI, Anthropic, AWS, GitHub, GitLab, GCP, Slack, Stripe, HuggingFace, PyPI, npm, SendGrid, Age, Vault), header-validated JWTs, `Authorization` headers, URI credentials, JSON `SECRET_KEYS`, and context-gated assignment secrets (`password`, `hasło`, `api_key`, etc.) with filters for type hints, null/env/call expressions, and Git/SHA hashes.
2. **Layer 2 — Validated structured PII (`dlp/pii.py`)**: IPv4/IPv6 (masking private + public IPs while allowing loopback `127.0.0.0/8`, `0.0.0.0`, `::1`, RFC 5737/3849 documentation ranges, version strings, and `::` code slices), emails, ISO 7064 mod-97 IBANs, Luhn-validated credit cards, checksum-validated Polish `PESEL`, `NIP`, and context-gated Polish national ID cards (`PL_ID_CARD` / Dowód Osobisty), US `US_SSN` / context-gated `US_ITIN`, context-gated `US_EIN`, checksum- and context-validated `US_ABA_ROUTING`, formatted phone numbers, Polish legal suffixes (`Sp. z o.o.`, `Sp. k.`, `Sp. j.`), and local OS usernames in home-directory paths (`C:\Users\<user>`, `/home/<user>`, `/Users/<user>`).
3. **Layer 3 — Local policy (`dlp/policy.py`, `dlp-policy.toml`)**: Optional gitignored TOML policy file (see `dlp-policy.example.toml`) for custom `deny_terms`, `internal_domains`, multi-word-safe `allow_terms`, and toggles for private IPs / local usernames.
4. **Layer 4 — Prose-only NER (`dlp/prose.py`, excluded from first qualified release)**: Kept in source behind `DLP_PROSE_NER=1` / `[prose_ner]`, but the `prose` packaging extra and `./install.sh --with-prose` are excluded from the first qualified release due to unresolved upstream Transformers/Optimum ONNX dependency advisories (see [dependency audit](dependency-audit.md)).

Headroom disables telemetry and the Kompress model while keeping its other optimizations active.

## Scope of protection

- The filter covers HTTPS POST requests with JSON payloads only for the hosts and paths listed in [the route registry](../../src/agent_dlp/proxy/routes.py). Unrecognized routes may pass through unfiltered. WebSocket traffic, traffic outside the proxy, and technical keys skipped during scanning fall outside the scope of protection.
- The SSE processor in `dlp/sse.py` reassembles chunked TCP frames **and** buffers partial `[REDACTED_...]` prefixes across consecutive SSE delta events for Anthropic (`text_delta`, `input_json_delta`, `thinking_delta`), OpenAI Chat Completions (`content`, `tool_calls`), OpenAI/Codex Responses (`output_text.delta`, `function_call_arguments.delta`), and Gemini / Cloud Code Assist (`candidates[].content.parts[].text`), including JSON-string escaping for streamed tool arguments.
- The [provider protocol compatibility matrix](../qualification/protocol-compatibility.md) lists tested routes, stream contracts, modes, and verification limits.
- Default mode relies on deterministic secret patterns, validated structured PII, and local policy rules. Share only the data the agent may need for the task.


## Optional model licenses

Default code-first mode does not load any ML models. For source-level experiments with the excluded Layer 4 prose NER profile, third-party models downloaded at runtime are governed by their own licenses; the default cached English model (`Isotonic/deberta-v3-base_finetuned_ai4privacy_v2`) is licensed under **CC-BY-NC-4.0** (non-commercial use) and can be overridden via `DLP_PROSE_EN_MODEL` or `dlp-policy.toml`, while the default Polish model (`pczarnik/herbert-base-ner`) is licensed under **CC-BY-4.0**.

# Detection and protection scope

[Documentation index](../README.md) · [Project overview](../../README.md)

## Protection Layers

The scanner in `src/agent_dlp/dlp/` uses Python 3.12+'s standard library for its default layers (instant startup, no ML dependencies required):

1. **Layer 1 — Code-aware secrets (`dlp/secrets.py`, `dlp/embedded.py`)**: PEM private keys, provider-prefixed API tokens (OpenAI, Anthropic, AWS, GitHub, GitLab, GCP, Slack, Stripe, HuggingFace, PyPI, npm, SendGrid, Age, Vault), header-validated JWTs, `Authorization` headers, URI credentials, CLI credential flags (`curl -u user:<pw>`, `docker login -p`, `mysql`/`mariadb`/`mysqldump -p<pw>`, `sshpass -p`, `redis-cli -a`, `mongosh -p`, `sqlcmd -P`, and long `--password`/`--token`/`--api-key` flags with prose-word filtering), `.pgpass` lines, `.netrc` stanzas, values under credential-named JSON keys (including inside bounded serialized JSON and fenced `` ```json `` tool outputs), and context-gated assignment secrets (`password`, `hasło`, `api_key`, prefixed names such as `DB_PASSWORD`, and quoted values of camelCase names such as `dbPassword`), credentials in calls, defaults, setters, SQL statements, Terraform variables, XML elements and `name`/`value` field pairs such as Kubernetes manifests, `Cookie` values, with filters for type hints, null/env/call expressions, and Git/SHA hashes.
2. **Layer 2 — Validated structured PII (`dlp/pii.py`)**: IPv4/IPv6 (masking private + public IPs while allowing loopback `127.0.0.0/8`, `0.0.0.0`, `::1`, RFC 5737/3849 documentation ranges, version strings, and `::` code slices), emails, ISO 7064 mod-97 IBANs, Luhn-validated credit cards, checksum-validated Polish `PESEL`, `NIP`, and context-gated Polish national ID cards (`PL_ID_CARD` / Dowód Osobisty), US `US_SSN` / context-gated `US_ITIN`, context-gated `US_EIN`, checksum- and context-validated `US_ABA_ROUTING`, labeled US National Provider Identifiers (`US_NPI`), formatted phone numbers, Polish legal suffixes (`Sp. z o.o.`, `Sp. k.`, `Sp. j.`), and local OS usernames in home-directory paths (`C:\Users\<user>`, `/home/<user>`, `/Users/<user>`).
3. **Layer 3 — Local policy (`dlp/policy.py`, `dlp-policy.toml`)**: Optional gitignored TOML policy file (see `dlp-policy.example.toml`) for custom `deny_terms` (redacted), opt-in `block_terms` (hard-blocked with HTTP `403` / `policy_blocked`), opt-in `media_images = "block"` (blocks inline/referenced image blocks and `data:image/` URIs with HTTP `403` / `media_blocked`, or `DLP_MEDIA_IMAGES=block`), `internal_domains`, multi-word-safe `allow_terms`, toggles for private IPs / local usernames, and opt-in bounded encoded-value scanning (`scan_encoded_values`, off by default, or `DLP_SCAN_ENCODED_VALUES=1`).
4. **Opt-in encoded-value inspection (`dlp/encoded.py`, off by default)**: When `scan_encoded_values = true`, runs bounded single-level decode-and-rescan (base64, base64url, single-line and indentation-aligned wrapped multiline blocks, plus even-length hex runs excluding 40/64-character hashes and binary `image/*`/`font/*`/`audio/*`/`video/*`/`application/pdf` blobs) through Layers 1 and 3 only (never recursive and never Layer 2 PII), masking the entire encoded run so restoration returns exact original bytes (or blocking when an encoded `block_terms` match or decoded block rule fires). Also matches exact-byte base64/base64url (all 3 alignments), hex, and percent-encoded forms of `block_terms` and `deny_terms` entries at least 8 UTF-8 bytes long (up to 512 eligible terms, prioritizing `block_terms`). Per-request bounds cap encoded candidates at `256 KiB`, decoded output at `2 MiB`, rescanned printable-UTF-8 runs at `256`, and raw candidate inspections at `8,192`.
5. **Layer 4 — Prose-only NER (`dlp/prose.py`, excluded from first qualified release)**: Kept in source behind `DLP_PROSE_NER=1` / `[prose_ner]`, but the `prose` packaging extra and `./install.sh --with-prose` are excluded from the first qualified release due to unresolved upstream Transformers/Optimum ONNX dependency advisories (see [dependency audit](dependency-audit.md)).

Headroom disables telemetry and the Kompress model while keeping its other optimizations active.

## US National Provider Identifiers

`US_NPI` masks the ten ASCII digits following a same-line label such as `NPI:`, `npi_number=` or `National Provider Identifier`. The number must start with 1 or 2 and pass the [CMS check-digit calculation](https://www.cms.gov/regulations-and-guidance/administrative-simplification/nationalprovidentstand/downloads/npicheckdigit.pdf) with issuer prefix `80840`. A valid checksum does not establish assignment to a provider.

The label and value must occur in the same scanned string. A quoted key in embedded JSON text can match. A separate JSON key does not supply context for a bare value. Unlabeled numbers, passport numbers, medical record numbers and CUI markings have no dedicated detection under this rule.

## Identifier profile evaluation (F08)

Keep labeled US NPI detection enabled. The scanner ships no default or opt-in passport, medical record number (MRN) or Controlled Unclassified Information (CUI) profile. The following candidate patterns exist only in tests.

| Candidate | Exact matches / false positives / misses | Precision | Recall | Clean code snippets flagged | Repository files flagged |
|---|---:|---:|---:|---:|---:|
| US NPI (runtime) | 2 / 0 / 0 | 100% | 100% | 0/5 | 0/42 |
| US next generation passport | 2 / 1 / 1 | 67% | 67% | 1/5 | 0/42 |
| Synthetic hospital MRN | 2 / 1 / 1 | 67% | 67% | 1/5 | 0/42 |
| Standalone CUI banner | 2 / 1 / 1 | 67% | 67% | 1/5 | 0/42 |

These December 2026 results describe deliberately selected synthetic code and prose examples. Exact matches require the expected category and character offsets. The clean code controls include intentional collisions. The separate repository check covers the same files as the scanner's clean-code regression. Neither sample estimates field performance.

- **Passports.** The labeled [US next generation format](https://travel.state.gov/en/passports/apply/help/security-design.html) matched a build alias and missed an abbreviated label. Reconsider a profile when a deployment can supply jurisdiction-specific field context and representative controls.
- **MRNs.** A fictional hospital's H-prefix and six digits also matched a maintenance request. The rule missed a chart ID label. Require issuer-specific field names and validation before offering a profile.
- **CUI.** A standalone banner matched an enum member and missed a qualified banner. Masking the banner would leave the body readable. A future document policy should reject the entire outbound request containing a marked document before forwarding any part. It would need reliable document boundaries and tests for split content. Do not rely on the current scanner to enforce that policy.

Reproduce the comparison from the repository root with the runtime environment active.

```sh
python -m tests.test_dlp --case CodeFirstScannerTests.test_identifier_profile_tradeoffs --case CodeFirstScannerTests.test_clean_code_corpus_zero_false_positives --case CodeFirstScannerTests.test_npi_check_digit_and_label_scope
```

## Scope of protection

- The filter covers HTTPS POST requests with JSON payloads only for the hosts and paths listed in [the route registry](../../src/agent_dlp/proxy/routes.py). Unrecognized routes may pass through unfiltered. WebSocket traffic, traffic outside the proxy, and technical keys skipped during scanning fall outside the scope of protection.
- The SSE processor in `dlp/sse.py` reassembles chunked TCP frames **and** buffers partial `[REDACTED_...]` prefixes across consecutive SSE delta events for Anthropic (`text_delta`, `input_json_delta`), OpenAI Chat Completions (`content`, `tool_calls`), OpenAI/Codex Responses (`output_text.delta`, `function_call_arguments.delta`, `custom_tool_call_input.delta`, `mcp_call_arguments.delta`, `code_interpreter_call_code.delta`, reasoning deltas), and Gemini / Cloud Code Assist (`candidates[].content.parts[].text`), including JSON-string escaping for streamed tool arguments. Gemini responses streamed as one JSON array use the same buffering.
- Anthropic signs thinking text, and the client has to send it back unchanged. The proxy therefore leaves placeholders in thinking text visible to the client. In a signed thinking block on a later request it masks only credentials, and `[block_terms]` still apply.
- A distinctive credential (at least 8 characters with a digit or mixed symbols, or at least 16 characters) that the session has already masked is masked again wherever it appears, for example when the agent repeats a restored password in a command. Short values and ordinary words are matched only by context.
- A private key without its `END` line, such as truncated tool output, is masked up to the last key line. Without its `BEGIN` line it is masked from the first key line.
- `token`, `pwd`, `credentials`, `pass` and `auth` often hold harmless values. A value under these names, in a cookie, in a sentence such as "the password is …" or in a Markdown table is masked only if it mixes letters and digits like a generated password.
- Terminal colour codes count as spaces, so a coloured value is detected like a plain one.
- The [leak corpus](../development/leak-corpus.md) lists the formats that are tested and the known gaps.
- Vault mappings store raw unescaped logical values; both buffered JSON restoration and streamed tool-argument restoration track JSON string nesting depth and escape each restored value once per level so restored JSON files remain valid JSON while reusing the same placeholder in plain text stays unescaped.
- The [provider protocol compatibility matrix](../qualification/protocol-compatibility.md) lists tested routes, stream contracts, modes, and verification limits.
- Default mode relies on deterministic secret patterns, validated structured PII, and local policy rules. Share only the data the agent may need for the task. For controls against deliberate exfiltration (egress filtering, isolation, canary tokens, and tool-call hooks), see [Hardening against deliberate exfiltration](hardening.md).


## Optional model licenses

Default code-first mode does not load any ML models. For source-level experiments with the excluded Layer 4 prose NER profile, third-party models downloaded at runtime are governed by their own licenses; the default cached English model (`Isotonic/deberta-v3-base_finetuned_ai4privacy_v2`) is licensed under **CC-BY-NC-4.0** (non-commercial use) and can be overridden via `DLP_PROSE_EN_MODEL` or `dlp-policy.toml`, while the default Polish model (`pczarnik/herbert-base-ner`) is licensed under **CC-BY-4.0**.

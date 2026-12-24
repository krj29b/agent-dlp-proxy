# Request JSON field coverage

The proxy inspects the decoded JSON body of mapped HTTPS POST requests in combined and DLP-only modes. The table shows how the walker treats representative fields in each built-in schema. The same walker handles registered gateway routes and uses their JSON structure to select field rules.

| API schema | String values scanned for redaction | Examples of preserved protocol strings |
| --- | --- | --- |
| [Anthropic Messages](https://platform.claude.com/docs/en/api/messages) and [Count Tokens](https://platform.claude.com/docs/en/api/http/messages/count_tokens) | `system`, `messages[].content` text and structured tool `input`/result content, tool descriptions, `tools[].input_schema` descriptions and examples, and `metadata` values | Root `model`, message `role`, content block `type`, `id`, `name`, and `tool_use_id`, tool names, and schema-node `type` |
| [OpenAI Chat Completions](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create) | `messages[].content`, `messages[].tool_calls[].function.arguments` as text, tool descriptions, `tools[].function.parameters` and `response_format.json_schema.schema` descriptions and examples | Root `model` and scalar `tool_choice`, message `role` and `name`, tool-call `id` and function `name`, and schema-node `type` |
| [OpenAI Responses](https://developers.openai.com/api/reference/resources/responses/methods/create) and [Responses Compact](https://developers.openai.com/api/reference/resources/responses/methods/compact) | `instructions`, `input` text and content values, function-call `arguments` and `output` strings, tool descriptions, and schema descriptions and examples in `tools[].parameters` and `text.format.schema` where present | Root `model`, `previous_response_id`, and `prompt_cache_key`, input-item `type`, `call_id`, function `name`, and `encrypted_content`, and schema-node `type` |
| [Gemini Generate Content and Stream Generate Content](https://ai.google.dev/api/generate-content) and [Count Tokens](https://ai.google.dev/api/tokens) | `contents[].parts[].text`, `systemInstruction` text, structured `functionCall.args` and `functionResponse.response`, and tool and output schema descriptions and examples. A nested `generateContentRequest` in Count Tokens receives generic recursive coverage. | Direct content `role`, function-call and response `name`, part `mimeType` within `inlineData` and `fileData`, function declaration names, and schema-node `type` |

Schema-node exclusions follow structural positions such as `properties`, `items`, and `anyOf`. A `type` string inside a schema example, a default object, or a structured tool payload is eligible for redaction. Nonempty string values under recognized credential field names such as `password` and `api_key` are masked in full.

| Representation | Compatible policy | Strict policy |
| --- | --- | --- |
| Eligible string values | Redact detections with string placeholders. | Redact detections with string placeholders. |
| Preserved protocol strings | Forward the original values. | Return local HTTP 422 when an enabled rule detects sensitive text. |
| JSON object keys, including dynamic keys and schema property names | Forward the original names. | Return local HTTP 422 when an enabled rule detects sensitive text in a key. |
| Numeric values, including values in lists | Keep JSON numbers. | Check the parsed number's string representation with the enabled rules. Return local HTTP 422 on detection or for a numeric value directly under a recognized credential field. |
| Booleans and null | Preserve as JSON literals. | Preserve as JSON literals. |
| HTTP headers, cookies, URL path and query | Outside JSON inspection. | Outside JSON inspection. Route matching still applies to the host and path. |

Use `proxy.route_policy = "strict"` to enable rejection. A rejected request stops before forwarding and receives a fixed message that identifies the representation category. Keys, numeric values, and preserved metadata keep their original structure on successful requests. Authentication headers are handled by transport independently of JSON inspection.

Detection depends on the configured detectors and allowlist. Custom identifiers without a matching rule can pass through. For eligible string values (excluding `SECRET_KEYS` and binary payloads), the proxy performs bounded inspection of serialized strict JSON objects/arrays and fenced `` ```json `` blocks (up to depth 8, 64 structural nesting levels, 4 MiB, 100,000 nodes, and 64 fenced blocks per request), applying `SECRET_KEYS`, layer scanning, policy rules, and `strict` preserved-field checks while preserving unchanged JSON bytes verbatim. Malformed JSON, non-standard JSON constants (`NaN`/`Infinity`), or over-budget embedded payloads fall back to normal plain-text scanning without leaking decoder errors. Base64 or encrypted strings remain opaque unless opt-in encoded inspection is enabled.

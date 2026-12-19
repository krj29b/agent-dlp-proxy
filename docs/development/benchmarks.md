# Offline benchmarks

[Documentation index](../README.md) · [Project overview](../../README.md)

## Offline token and prompt-cache benchmark

Run `.venvs/runtime/bin/python -m benchmarks.token_cache` with both runtime environments installed. On Windows use `.venvs/runtime/Scripts/python.exe`. Add `--output path/to/report.json` to save the report. The benchmark launches isolated loopback stacks for DLP-only, compression-only, and combined modes and compares them with a direct loopback control. Each route gets the same four requests covering stable, growing, and edited context. The Headroom configuration matches the default stack profile, with Kompress and the Headroom response cache disabled.

- `original` measures the submitted prompt. `post_dlp` measures it after redaction and `post_compression` measures it as received by the provider stub after Headroom. `upstream` is available in all modes. A skipped stage is `null`.
- `tokens` counts lexical units in compact JSON for prompt-bearing fields. The estimator counts words and punctuation, attaches whitespace to the next unit, and excludes model and generation controls. `prefix` counts consecutive identical units shared with the previous request on the same route and stage. The first turn has no previous request. Provider tokenizers, cache thresholds, and retention can differ from this approximation.
- `net_reduction` and `compression_reduction` are fractional reductions relative to the original prompt and the Headroom input respectively. A negative value indicates growth and an empty baseline yields `null`. `latency_ms` is the full local request round trip, including connection setup.
- `stub_usage` checks normalization using fixed synthetic usage values. Missing fields stay `null`. Anthropic total input requires all three input categories. Cost and actual provider cache behavior require live usage and exact pricing. [OpenAI prompt caching](https://platform.openai.com/docs/guides/prompt-caching), [Anthropic prompt caching](https://platform.claude.com/docs/en/build-with-claude/prompt-caching), [Gemini generation usage](https://ai.google.dev/api/generate-content).

## Offline coding-task fidelity benchmark

Run `.venvs/runtime/bin/python -m benchmarks.coding_fidelity` with both runtime environments installed. On Windows use `.venvs/runtime/Scripts/python.exe`. Add `--output path/to/report.json` to save the report. The benchmark runs six versioned OpenAI Responses fixtures through the direct loopback control and all three proxy modes. It exits with status 1 if any fixture fails.

- Repair, refactor, and structured-edit tasks require exact edits to fixture files in a temporary workspace. Checks cover patch applicability, Python syntax and behavior, and preservation of untouched JSON fields.
- Code-explanation and log-diagnosis tasks require exact structured facts. The streamed tool-call fixture requires the expected tool name and exact restoration of a synthetic value split across argument deltas. Protected modes also check that the value was absent upstream.
- The report records fixed outcome labels, elapsed time, and stub usage where provided. The completion rate counts gradeable responses, the pass rate counts successful grades, and the timeout rate uses all attempted tasks. The invalid tool-call rate uses tool tasks only.

These fixtures measure transport and semantic fidelity for scripted responses. Evidence about model task success requires separate paired model trials.

The [performance regression qualification guide](../qualification/performance-regressions.md) documents the deterministic CI gate, versioned corpus baseline, and controlled timing comparison.

## Local tests

For the current test commands and quality gate, see [Contributing](../../.github/CONTRIBUTING.md#test-and-check) and [targeted testing](test-impact-map.md).

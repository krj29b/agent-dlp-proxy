# ADR-007 Extended detector provenance

Accepted 2026-12-22

## Context

The original detector fingerprint covers built-in pattern specifications, selected constants, priorities and the detector-set version. Changes to a Python validator or execution order can leave that value unchanged. Comparing releases requires both rule definitions and declared execution behavior.

## Decision

Keep the original `version`, `digest` and 12-character `digest_prefix` stable under the existing algorithm. Change the detector-set version deliberately for a new ruleset generation. Version the report format separately with `schema_version`. Readers accept legacy detector records without this field. The version belongs to the nested detector record, independently of any enclosing report.

Schema 2 adds the number of registered groups and three SHA-256 values. Serialize specifications as UTF-8 JSON with sorted object keys, compact separators and literal Unicode. Do not rely on Python function names, bytecode, paths or source formatting.

- Each group hashes its layer, ID, sorted categories, named patterns with flags, and associated constants. The aggregate `rules_digest` covers the ID-to-digest mapping and overlap priorities.
- Each group hashes its layer, ID, validator revision and optional prefilter ID and revision. The aggregate `implementation_digest` covers those hashes in execution order and shared algorithm revisions.
- Encoded inspection reuses existing groups. Its `encoded_rules_digest` includes the RFC-008 patterns and bounds plus prefix, multiline and retry limits. This digest feeds the aggregate rules identity. Increment `encoded_revision` for changes to decoding or rescan behavior. It feeds the aggregate implementation identity. Both fields describe installed capabilities regardless of the runtime policy.
- The `detector_digest` covers the ordered pair of rules and implementation digests. Group inventories and aggregate identities are cached for the process lifetime.

Register new groups in execution order, associate all shared constants, and add positive and negative conformance cases. Increment validator, shared algorithm or prefilter revisions whenever their behavior changes, including changes to hardcoded constants outside the rule specification. Update golden tests after reviewing the affected identities. Update the schema version for incompatible serialization changes.

## Disclosure and limitations

Only explicit local diagnostics include the effective policy fingerprint. Retain the internal lifecycle fingerprint for service matching. New proxy snapshots omit the old policy prefix. Readers discard that field when projecting old snapshots. Do not publish policy exports since equality can disclose configuration reuse.

Model metadata is separate from the built-in identity. When prose scanning loads, record language, backend, known revision and a digest of a locally identified weight file when available. A hash describes that file only. It cannot attest to tokenizer files, model authenticity or runtime behavior. Unknown weights remain unverified. Default scanning does not import the optional model stack.

Routine reports contain aggregate metadata. The 20 detector groups exclude the optional encoded inspection layer. The legacy digest keeps the original RFC-008 specification. Check enabled layers to see whether encoded scanning was requested. Scanner metrics track the union of completed layers since reset, in evaluation order. A skipped layer is absent until it completes. Candidate skips inside a running layer have separate counters. An incomplete local evaluation reports the affected layer explicitly. The CLI exports the full inventory on demand. Session comparisons return null for missing or incompatible snapshots. A matching identity depends on accurate revision declarations and does not prove equivalent execution. Retain source revision, runtime metadata and conformance evidence for qualification.

See the [CLI reference](../../reference/cli.md#detector-inventory) and [registry map](../architecture-map.md#built-in-detector-registry).

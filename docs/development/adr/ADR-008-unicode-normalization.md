# ADR-008 Offset-preserving Unicode inspection

Proposed 2026-12-22

## Decision

Keep the original detector pass and add an opt-in inspection view. Remove selected invisible characters, decompose with the Python Unicode database, order combining marks and compose unblocked pairs, including Hangul. Compare the result with whole-string NFKC before trusting any offsets. Bound each pending sequence to 256 decomposed units and 256 source positions. The [policy reference](../../reference/configuration.md) lists the allocation and expansion budgets.

Retain a source interval per output character when offsets change. An expansion repeats its original interval. Composition covers the contributing originals. Project each match to the enclosing source range, including interior removed characters and any intervening reordered marks. Identity offsets use ranges. Discard the view after each evaluation. The cache holds offsets and attribution. Only original substrings enter session mappings.

Run secrets, structured PII and literal policy matching on changed views. Reuse original policy patterns. Keep encoded inspection and prose NER separate. Skip auxiliary inspection for provider binary and signature fields. Resolve all spans in original coordinates with unchanged priorities and literal guards.

## Consequences

Share limits across inspected request leaves or hook fields. Strict preserved-field checks use an independent budget. ASCII and complete cache hits need no normalization work. Incomplete evaluations cannot authorize forwarding or commit mappings. Monitoring hooks retain their existing nonblocking behavior.

Schema 2 gains an optional normalization rules digest and revision pair. Include the Unicode database version and budgets in the rules digest. Preserve the legacy digest and registered group count. Changing Python Unicode versions can change the aggregate identity even with identical source code.

Compatibility folding and invisible removal can join distinct source tokens. Enable the feature only after reviewing clean multilingual workloads. Cross-script lookalike mapping and recursive decoding remain outside this decision.

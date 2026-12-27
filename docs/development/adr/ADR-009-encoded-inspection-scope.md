# ADR-009 — Scope of encoded inspection

Accepted on 2026-12-22 for F04. This decision records the behavior of `7adf3bf` (PR #135).

## Decision

Keep encoded inspection opt-in. When enabled, the scanner decodes eligible
Base64 and Base64url text once under the request budget. Separately, it
matches generated Base64, Base64url, hex and percent-encoded variants of
configured `deny_terms`. A percent-encoded match covers the matched source
range. General URL decoding and recursive decoding remain out of scope.

## Consequences

A credential hidden by percent escapes can go undetected even when encoded
inspection is enabled. Matching configured terms gives predictable coverage
for specific values. It cannot provide general detection across URL components.

The scanner sees arbitrary code and prose. For example, a plus sign can be
literal text or represent a space in form data. Decoding the entire string
could change detector boundaries or associate a finding with the wrong source
range. Another inspection pass also consumes time and memory on ordinary URLs.
The current qualification covers bounded Base64 inspection and policy variants.
It does not establish the incremental benefit of general URL decoding.

## When to reconsider

Reopen the decision when a representative, reproducible missed detection can
be demonstrated with a synthetic fixture. Compare coverage and false positives
against the current scanner on clean code, URLs and form data. Specify component
boundaries, plus signs, malformed escapes and UTF-8 handling. Require exact
source restoration through JSON and SSE, bounded candidate and byte counts,
and measured latency and peak memory under concurrent load. Test exhaustion
in the proxy, CLI and hooks separately.

See [the scanner](../../../src/agent_dlp/dlp/encoded.py),
[`EncodedScanningTests`](../../../tests/unit/test_encoded.py) and the
[threat model](../../security/threat-model.md).

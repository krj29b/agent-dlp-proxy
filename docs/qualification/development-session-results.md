# Development session results

On December 5, 2026, we used Agent DLP Proxy in combined mode for a continuous Codex development session lasting 4 hours, 28 minutes, and 16 seconds.

| Metric | Recorded value |
| --- | ---: |
| Requests processed by Headroom | 245 |
| Cumulative input tokens before compression | 36,140,597 |
| Tokens removed through context compression | 4,742,692 |
| Compression rate | 13.12% |
| Redaction events | 7,863 |
| Requests with at least one redaction | 243 |
| Streaming responses | 245 |
| Placeholders restored in streaming responses | 3 |
| Streaming restoration fallbacks | 0 |

The token counts come from Headroom's session counters. The input total adds the pre-compression token count for each request, including context sent again on later requests. The compression rate divides the tokens removed by this total. The redaction and restoration figures come from the proxy's session statistics. A value detected again in a later request can count as another redaction event.

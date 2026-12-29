# Codex coding rehearsal

The [offline rehearsal](../../../development/coding-eval.md#rehearse-the-subscription-gateway-offline) used seed 17, Codex CLI 0.179.0 on Linux x86-64, a scripted TLS origin and synthetic authentication. The client had no login mount. Docker restricted the network to loopback. A separate disposable grader checked each returned workspace.

| Scope | Passed | Model POSTs | Protected raw matches |
|---|---:|---:|---:|
| P01 through P08, DLP only | 8/8 | 62 | 0 |
| P01 through P08, combined | 8/8 | 62 | 0 |
| P04, four arms | 4/4 | 20 | 0 |
| P04, four arms after tightening evidence checks | 4/4 | 20 | 0 |

P04 appears in each row. These runs cover 18 distinct task and arm combinations. P08 needed 23 requests in each protected mode. P04 needed five per arm. The mock confirmed bearer forwarding, including through the native Headroom client and relay. Each protected task containing planted values showed raw input, mapped placeholders and zero raw matches at the two outbound checkpoints. The two clear arms deliberately passed synthetic values to the local origin. A separate scan of all four batch directories found no planted values in exported files.

The final P04 run used local image ID prefixes `4e0e03c203e7` (client), `075d34daf607` (grader) and `1766e3da8ce1` (service). The earlier runs were checked against the same positive evidence requirements from their stored counters.

The scripted origin chooses the tools and supplies synthetic usage. Live subscription routing through Headroom, model-generated edits, actual token use and quality comparisons remain unverified. The gateway buffers SSE for tool validation. This rehearsal does not measure incremental delivery.

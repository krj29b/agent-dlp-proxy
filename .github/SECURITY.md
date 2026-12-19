# Security policy

## Reporting a vulnerability

Open the [repository's Security tab](https://github.com/krj29b/agent-dlp-proxy/security) and select **Report a vulnerability** to send a private report to the maintainers. If you cannot access the form, use a private contact you already have for the maintainers or ask for one through [GitHub Issues](https://github.com/krj29b/agent-dlp-proxy/issues) without including vulnerability details.

In the private report, include the affected version or commit, platform, runtime profile, expected and observed behavior, and impact. Use synthetic data for any example. Keep real credentials, personal data, CA private keys, raw payloads, and restoration mappings out of the report and its attachments.

## Triage and disclosure

Maintainers aim to acknowledge private reports within three business days and provide an initial assessment within ten business days. These are response targets. Fix and disclosure dates are agreed with the reporter according to impact, exploitability, and the time users need to upgrade.

| Severity | Triage criteria |
| --- | --- |
| Critical | Practical, broad compromise of protected traffic or the interception trust boundary with few or no prerequisites. |
| High | Sensitive values can leave a supported protected route, or isolation between flows fails, under realistic conditions. |
| Medium | Exposure or loss of protection requires a restrictive configuration, unusual conditions, or existing local access. |
| Low | Limited security impact or primarily a defense-in-depth issue. |

1. Confirm the affected versions, modes, and routes, and record the impact and severity in the private report. Use synthetic data for verification. Coordinate privately with affected dependency maintainers when the issue crosses repository boundaries.
2. Keep the report, patch, and regression tests private until the coordinated disclosure date. Use a private GitHub advisory and temporary private fork when appropriate. For active exploitation, prioritize containment and communicate mitigations as soon as users can act on them safely.
3. Patch `main` and qualify a security release for the latest supported release. Users on older releases should upgrade to the fixed version. If the support policy adds multiple supported release lines, prioritize critical and high severity backports where the fix can be qualified on those lines. [Compatibility policy](../docs/reference/compatibility-policy.md)
4. Publish the advisory with affected and fixed versions, severity, mitigations, and upgrade instructions. Request or reference a CVE when appropriate. Coordinate credit with the reporter and link the advisory from the release notes.

See the [incident response playbook](../docs/security/incident-response.md) for local CA rotation, credential revocation, and recovery from compromised configuration. See the [threat model](../docs/security/threat-model.md) for the protection boundary and verified coverage.

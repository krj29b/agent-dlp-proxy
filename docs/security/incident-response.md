# Local incident response

## Contain and assess

1. End active agent sessions and run `agent-dlp stop`. Confirm `agent-dlp status --json` reports `STOPPED`. Keep agents stopped until the intended protection is verified again.
2. Record the affected release, mode, routes, and approximate time window. Keep evidence in restricted local storage. Exclude credentials, CA private keys, policy values, raw payloads, and restoration mappings from reports and attachments. Use a clean machine for recovery if the original machine or account was compromised.
3. If credentials may have reached an unintended recipient, revoke or rotate them through the issuing provider. Review the provider's access logs and any affected organization accounts. Rotating the interception CA addresses TLS trust, while provider-side revocation addresses exposed API credentials. [Private reporting](../../.github/SECURITY.md#reporting-a-vulnerability)

## Rotate the interception CA

1. Find `ca_dir` and `state_dir` with `agent-dlp config show --json`. The generated `ca-bundle.pem` lives in the checkout root by default, or in your custom state directory. The default CA directory is `~/.mitmproxy` and may be shared with another mitmproxy installation. Identify other users of that CA before changing shared files.
2. Remove trust in the old CA from any OS, browser, or application trust store where it was added. Replace manual bundle references and close clients still carrying the old proxy environment. Keep the old CA files in restricted storage if needed for investigation.
3. Create a new, empty CA directory with access limited to the account running the proxy. Set `[paths].ca_dir` in `agent-dlp.toml` to the new directory, or set `DLP_CA_DIR` in the environment used to start the proxy. Check the effective setting if the environment already overrides the file.
4. Start the stack with `agent-dlp start`. mitmproxy generates a new CA and the stack builds the client bundle. Verify the new public certificate has a different fingerprint from the old one and check `agent-dlp status --json` for `READY` and `enabled_on_mapped_routes`. Relaunch agents through `agent-dlp run` so they receive the new bundle. [Runtime settings](../reference/configuration.md#configuring-ports-and-local-paths)

To retire a CA without replacing it, stop the stack and close the agents using its bundle. Remove any manually installed copies of the public certificate from the trust stores that received it. After checking for other mitmproxy users, remove the retired CA files and generated bundle. Restrict any retained key backup to the accounts authorized to hold it and follow your incident retention policy.

## Recover policy and route packs

1. With the stack stopped, identify the effective config, policy and route-pack paths and any environment overrides. Preserve suspect files in restricted storage. Restore reviewed copies of `agent-dlp.toml`, `dlp-policy.toml` or the explicit policy file, and all referenced TOML route packs from a trusted source.
2. Review detection and allowlist changes, the selected mode, added hosts and path patterns, and forwarding origins. Confirm that each configured origin belongs to the intended service. Review access logs and rotate credentials associated with any untrusted origin. Built-in and external routes are described in the [threat model](threat-model.md#coverage-and-failure-behavior).
3. Run `agent-dlp doctor --protocol-probe --json`, then start the stack and confirm `READY`, the intended mode, and `enabled_on_mapped_routes`. The doctor probe uses isolated synthetic traffic. If you restored an external route, verify its specific destination and behavior with synthetic data before resuming normal traffic.

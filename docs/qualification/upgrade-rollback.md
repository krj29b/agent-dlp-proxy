# Upgrade and rollback qualification

Use this procedure for an existing Git checkout of the proxy. The installer recreates managed environments from the selected revision. Keep the existing checkout and its operator files together. If using source archives, use a separate directory for each release and follow the [tag and artifact verification procedure](../reference/release-verification.md).

## Upgrading from v0.11.0

For the proposed v0.12.0 changes, existing configuration and policy files need no edits. [PR #145 CI](https://github.com/krj29b/agent-dlp-proxy/actions/runs/51479750550) exercised upgrade from v0.11.0 and rollback on Linux x64, Linux ARM64, Windows and macOS. Repeat on the versioned candidate.

- [Unicode inspection](../reference/configuration.md) defaults to off. If you opt in, restore the previous policy and unset `DLP_SCAN_NORMALIZED_VALUES` before rolling back.
- Keep single-file consumers on schema v1. When passing [multiple paths](../reference/cli.md#multiple-files) to `scan --json`, parse the complete v2 envelope and map positional IDs to the original arguments.
- Treat `inspect` output as sensitive. The transformed request can include undetected values. Keep it out of shared logs.
- Allow new optional JSON fields. The [transport breakdown](evidence/2026-12-24/proxy-qualification.md#opencode-stream-completion) counts errors before and after the terminal marker within `flow_errors`. Do not add these counts to the total or infer successful delivery from the marker alone.

## Upgrade

1. Finish active agent sessions. Record the current revision, configured mode, and the paths reported by `agent-dlp config show --json`. Back up `agent-dlp.toml`, `dlp-policy.toml` or the explicit policy file, external route packs, and the CA directory. Keep the CA backup private.
2. Run `agent-dlp stop` using the currently installed version. Confirm `agent-dlp status --json` reports `STOPPED` and the managed listeners are closed before switching the source or recreating environments.
3. Check out the verified target tag in the same Git checkout. Run `bash install.sh --recreate --no-start --no-wrappers`. In an archive installation, copy the backed-up operator configuration into the new directory, confirm its policy and route-pack paths resolve there, and point it at the existing CA directory.
4. With the selected release's runtime Python, run `-m agent_dlp doctor --protocol-probe --json`, then `-m agent_dlp start` and `-m agent_dlp status --json`. The current layout uses `.venvs/runtime/bin/python` (`.venvs/runtime/Scripts/python.exe` on Windows). For releases with a top-level `agent_dlp.py`, use that script in place of `-m agent_dlp`. Historical releases may use `.venv`. Confirm the configured mode matches the old installation, the state is `READY`, and protected modes report `enabled_on_mapped_routes`. After verification, run the new release's `install-wrappers.sh` with your usual wrapper directory to refresh the installed launchers.

## Roll back after a failure

Keep agent sessions closed. If the candidate stack started, stop it with the candidate CLI and verify the tracked processes and listeners stopped before switching sources. If installation failed before the stack started, confirm the previous listeners remain closed. If shutdown cannot be verified, resolve the reported lifecycle error before continuing.

Return to the recorded revision or previous archive directory. Restore backed-up operator files if needed, recreate the previous release's environments with `bash install.sh --recreate --no-start --no-wrappers`, and repeat the doctor, start, and status checks. Run the restored release's `install-wrappers.sh` to regenerate the installed launchers. Confirm the original mode and CA are in use before resuming agent sessions.

## Automated coverage

The [upgrade and rollback CI job](../../.github/workflows/ci.yml) runs [the migration script](../../scripts/test-upgrade.sh) on Linux x64, Linux ARM64, macOS, and Windows. Each job uses a disposable checkout, a synthetic TOML policy and route pack, a separate mitmproxy CA directory, and loopback-only service and diagnostic traffic. The script upgrades `v0.1.0` to `v0.2.0` and rolls it back. It also upgrades from the prior first-parent release tag to the candidate. It forces offline dependency failures during the upgrade and during recreation of a running candidate, then rolls back to the prior release after each failure.

The assertions cover the running release version, protected readiness, the synthetic protocol probe, byte-for-byte preservation of operator files and CA material, cleared process records and closed loopback listeners after failure, and exit of the recorded candidate processes. CI exercises combined mode. Pass `dlp-only` to run the same sequence locally against a disposable checkout with both historical tags available.

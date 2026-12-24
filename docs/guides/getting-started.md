# Getting started

[Documentation index](../README.md) · [Project overview](../../README.md)

## Installation from scratch

Use the [verified source tarball](../reference/release-verification.md#verify-a-tagged-release) for the managed stack. Skip the extraction step if you already have a trusted source checkout. The wheel lets Python programs import `agent_dlp`. It omits the installer, dependency locks and local probe fixtures.

| Platform | Where to run both commands |
| --- | --- |
| Windows | Git Bash from Git for Windows |
| macOS | Bash (run `bash` first if your shell is zsh) |
| Linux | Bash |

Open the extracted directory in that shell. Make sure [uv](https://docs.astral.sh/uv/) is on PATH and you can download Python and packages. The default **combined** mode masks detected values before compression. For masking without Headroom, set `mode = "dlp-only"` in `agent-dlp.toml` before installation. [Compression-only disables DLP](user-guide.md#operating-modes).

```bash
bash ./install.sh --bin-dir "$PWD/.build/bin" --no-path-update
bash ./agent-dlp.sh status --protocol-probe
```

Wait for the installer to finish successfully before running the second command. The installer provisions the locked environments, runs the test suite, creates checkout-local launchers and starts the services. The commands leave shell profiles, Windows User PATH and global trust stores unchanged.

Look for all three lines in the default mode.

| Output | Meaning |
| --- | --- |
| `State READY` | This checkout's services passed readiness checks. |
| `Protection enabled on mapped routes` | Masking applies to supported requests routed through the proxy. |
| `Functional DLP health pass` | A separate loopback fixture verified synthetic JSON and streaming traffic without a provider account. |

A successful probe can coexist with a stopped stack. Check readiness separately in the same output. The probe cannot establish which traffic a real agent sends through the proxy.

**Finish the trial** with `bash ./agent-dlp.sh stop`. To continue, run `export PATH="$PWD/.build/bin:$PATH"` from the checkout in each new shell, then follow the [user guide](user-guide.md#running-the-stack).

## First-run problems

| Symptom | Next step |
| --- | --- |
| Bash or uv is missing | Use the shell listed above and confirm `uv --version` works there. |
| Download or dependency failure | Check access to the package and Python downloads. Retry the installer with the same arguments and keep hash verification enabled. |
| Wrapper conflict | Choose an empty checkout-specific directory or [review ownership](#remove-an-installation). |
| State differs from `READY` | Check the reported component and [port settings](../reference/configuration.md). Combined mode uses loopback ports 8080 and 8781?8783 by default. |
| Probe fails or is skipped | Run `bash ./agent-dlp.sh doctor --protocol-probe` and check [stage diagnostics](troubleshooting.md#doctor-and-synthetic-protocol-probe). Compression-only reports DLP health as inapplicable. |

See [manual setup and wrapper options](user-guide.md#advanced-installation) for custom installations or migration. The [first-run measurements](../qualification/first-run.md) describe what CI has verified.

## Check readiness, recover, or remove the installation

Run `agent-dlp doctor` to check prerequisites and policy. Run `agent-dlp status --json` to inspect listener conflicts, service health and protection. After fixing a startup problem, run `agent-dlp restart` and check status again. Keep the selected mode when repairing its dependencies.

To rebuild an environment on the same revision, finish active sessions and run `./install.sh --recreate --no-start --no-wrappers`. If the checkout has a process registry, the installer stops the tracked services first and aborts if it cannot verify shutdown. Run `agent-dlp doctor`, then `agent-dlp start` and `agent-dlp status`. When changing revisions, follow the [upgrade and rollback procedure](../qualification/upgrade-rollback.md).

### Remove an installation

Finish active sessions and run the following from the original checkout. Substitute the original wrapper directory, or omit `--bin-dir` to use `BIN_DIR` or its default `~/bin`. Run stop and status through the checkout so another installation on PATH cannot select the wrong stack.

```bash
bash ./agent-dlp.sh stop
bash ./agent-dlp.sh status
# Confirm STOPPED before continuing.
bash ./install-wrappers.sh --bin-dir "$PWD/.build/bin" --preview-removal
bash ./install-wrappers.sh --bin-dir "$PWD/.build/bin" --remove-wrappers
```

Preview is read-only. Removal checks again, removes only matching Bash and Windows launchers and succeeds if they are already absent. Both operations refuse while the checkout has a process registry. Only the existing stack manager handles shutdown. For incomplete installations without runtime Python, set `AGENT_DLP_INSTALL_PYTHON` to the absolute path of a trusted Python 3.12+ executable.

The installer compares each fixed launcher name with the complete script it would generate for this checkout. A mismatch, linked file, linked directory component or Windows reparse point blocks the operation. Use the physical directory and the original checkout path. Inspect edited or older scripts before moving them aside manually. For another checkout's launchers, use that checkout or choose a separate directory. Do not edit the directory concurrently.

Newly provisioned environments have a local `.agent-dlp-owner-v1` receipt containing a digest of their path, directory identity and `pyvenv.cfg`. Preview flags missing or changed receipts for manual review. Wrapper removal works independently of these receipts. The receipt cannot establish ownership of files added later, so environment cleanup stays manual.

**Manual recovery and cleanup.** With the stack stopped, verify launcher targets and remove only those belonging to this checkout. Review `.venvs/runtime`, `.venvs/headroom` and `.venvs/quality` before retiring individual installer-created environments. Preserve any user files inside them. Remove only PATH entries you added exclusively for this installation. Configuration, policies, route packs, runtime hooks, logs, redirected state and certificate bundles remain untouched. The CA directory may be shared. Handle any trust-store changes separately using the [CA guidance](../security/incident-response.md).

## CA certificate

On its first start, mitmproxy generates a public certificate at `~/.mitmproxy/mitmproxy-ca-cert.pem`. The startup script creates `ca-bundle.pem` by combining the certificates from `certifi` with the local mitmproxy CA certificate. The launcher configures the agent to use that bundle. Keep `mitmproxy-ca.pem` local because it contains the CA private key.

On Windows, use a dedicated CA directory on a filesystem that supports Windows ACLs. Stack startup restricts that directory and any existing private-key files to the launching account and Local System. Restart a running stack to apply the permissions. Rotate the CA if its private key may have been copied under earlier permissions.

If a client on macOS or Linux requires the certificate in the system trust store, run the appropriate command manually.

**Ubuntu or Debian**

```bash
sudo install -m 0644 "$HOME/.mitmproxy/mitmproxy-ca-cert.pem" /usr/local/share/ca-certificates/ai-dlp-mitmproxy.crt && sudo update-ca-certificates
```

**macOS**

```bash
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$HOME/.mitmproxy/mitmproxy-ca-cert.pem"
```


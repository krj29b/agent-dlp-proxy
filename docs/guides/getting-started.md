# Getting started

[Documentation index](../README.md) · [Project overview](../../README.md)

## Installation from scratch

For a tagged release, verify the archive using the [release verification guide](../reference/release-verification.md) before extraction.

Use a Bash shell on Linux or macOS, or Git Bash on Windows. Install `uv` and make it available on `PATH`. The installer needs network access to download managed Python and packages. Select available loopback ports before installing if the defaults are occupied. The installer creates the environments for the selected mode, runs `python -m tests.test_dlp`, installs the wrappers and starts the stack. See the [installation and lifecycle qualification record](../qualification/p1-qualification.md) for results by platform and mode.

```bash
./install.sh --bin-dir "$PWD/.build/bin" --no-path-update
export PATH="$PWD/.build/bin:$PATH"
agent-dlp status
```

This sets PATH for the current shell. Add the dedicated wrapper directory to PATH in later sessions to keep using the commands. Running `./install.sh` with no flags uses the default wrapper directory and updates shell startup files and Windows User PATH as applicable. Use a dedicated directory per checkout. A conflicting or edited launcher blocks installation before any launcher is written.

Use `--no-start` to install before starting services, or `--no-wrappers` to manage the checkout using its runtime Python. `--with-quality` installs the development tools in `.venvs/quality`.

To migrate an existing checkout, rerun `./install.sh --recreate` with your usual wrapper options. Add `--with-quality` if you use the quality tools. The installer stops the managed stack, provisions fresh environments under `.venvs/` and refreshes the wrappers. Once the new installation works, the legacy `.venv`, `.headroom-venv` and `.quality-venv` directories can be retired.

For a DLP-only installation, set `mode = "dlp-only"` in `agent-dlp.toml` before running the installer. This installs the Python 3.12 DLP environment. Combined and compression-only installations also install the isolated Python 3.12 Headroom environment.

To install the default combined mode manually:

```bash
uv venv --seed --python 3.12 --python-preference only-managed .venvs/runtime
uv venv --no-project --python 3.12 --python-preference only-managed .venvs/headroom

dlp_python=.venvs/runtime/bin/python
headroom_python=.venvs/headroom/bin/python
if [[ -x .venvs/runtime/Scripts/python.exe ]]; then
    dlp_python=.venvs/runtime/Scripts/python.exe
    headroom_python=.venvs/headroom/Scripts/python.exe
fi

uv pip sync --require-hashes --only-binary :all: --strict --python "$dlp_python" constraints/dlp.txt
uv pip install --offline --no-deps --python "$dlp_python" -e "$PWD"
uv pip sync --require-hashes --only-binary :all: --strict --python "$headroom_python" constraints/headroom.txt

"$dlp_python" -m tests.test_dlp
bash ./install-wrappers.sh
bash ./agent-dlp.sh start
```

For direct Windows PowerShell launches after installation, see the [CLI reference](../reference/cli.md#command-behavior-and-legacy-wrappers).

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


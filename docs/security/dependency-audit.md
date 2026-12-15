# Runtime dependency audits

CI installs and audits the supported runtime profiles from PyPI on Linux. Each audit checks the installed direct and transitive Python packages and fails on unapproved findings or audit errors.

| Profile | Runtime | Lock file | Status |
| --- | --- | --- | --- |
| Default DLP and mitmdump | `.venvs/runtime`, Python 3.12 | `constraints/dlp.txt` | Supported (time-bounded exception for unreachable Tornado `6.5.10` CVEs; expires `2027-03-31`) |
| Headroom proxy | `.venvs/headroom`, Python 3.11 | `constraints/headroom.txt` | Supported (`0` findings) |
| Quality and audit tools | `.venvs/quality`, Python 3.12 | `constraints/quality.txt` | Development and CI |
| DLP with prose NER (`prose` extra) | — | — | **Excluded** from the first qualified release |

Run `scripts/quality_gate.py --audit` with the quality environment's Python to audit the two installed runtime environments on the current machine. Windows and macOS can resolve platform-specific packages that the Linux jobs do not install. OS packages, model weights, code vendored into wheels, and vulnerabilities absent from the PyPI advisory service are outside this check.

## Lock files and inventory

Each environment has a separate universal uv requirements lock. This preserves the Python 3.11 Headroom environment alongside the Python 3.12 DLP and quality environments. The installer and CI synchronize exact versions, enforce SHA-256 hashes, and install wheels. Synchronization can remove packages outside the selected lock from the managed environment. Use the installer's `--recreate` option to verify a fresh installation when migrating from an existing environment.

Use the CI resolver version, uv 0.13.5. After changing `pyproject.toml`, regenerate and review the locks. The updater prefers existing pins where the declared dependencies allow them. CI recompiles the locks with the same resolver and fails if any differ.

```bash
bash scripts/compile-locks.sh update
bash scripts/compile-locks.sh check
```

For regular CI and release tag runs, download `runtime-packages-dlp` and `runtime-packages-headroom` from the corresponding Actions run. Each artifact includes `runtime-packages.txt`, a CycloneDX JSON SBOM (`sbom.cdx.json`), and a package license inventory (`licenses.json`) for the installed Linux runner environment. The clean-install and quality matrices exercise the locks on Linux x86-64, Linux ARM64, macOS, and Windows.

The license check reviews declared metadata against the supported license labels for the current model, in which the installer fetches third-party wheels separately from the project source. CI fails on unreviewed labels or missing metadata. The two exact `mitmproxy-linux` and `mitmproxy-rs` versions identified in the checker contain the upstream MIT license in their wheels despite missing license classifiers. The checker verifies the exact MIT license text from the `tiktoken` 0.14.0 wheel by hash. Separately review bundled components and attribution obligations before distributing third-party wheels. [mitmproxy Rust components license](https://github.com/mitmproxy/mitmproxy_rs/blob/v0.12.16/LICENSE)

## Third-party licenses and attribution

The release assets contain only this project's source archive and its `agent_dlp_proxy` wheel, both under the [MIT License](../../LICENSE). They vendor no third-party code. The installer downloads every dependency from PyPI into the local `.venvs/runtime` and `.venvs/headroom`, and each installed wheel carries its own license files. The project therefore does not need a `NOTICE` file for its current distribution model.

| Direct dependency | Profile | License |
| --- | --- | --- |
| `mitmproxy` 12.3.1 | DLP | MIT |
| `psutil` 7.2.2 | DLP | BSD-3-Clause |
| `certifi` 2026.11.20 | DLP, Headroom | MPL-2.0 |
| `backports.zstd` 1.7.0 (Python below 3.14) | DLP | PSF-2.0 |
| `headroom-ai[proxy]` 0.45.0 | Headroom | Apache-2.0 |
| `meteorjson[orjson]` 3.13.0 | Headroom | MPL-2.0 AND (Apache-2.0 OR MIT) |

Transitive dependencies are covered by `licenses.json` in each CI dependency artifact and checked by `scripts/check-licenses.py`. Both runtimes include weak copyleft licenses (MPL-2.0 for `certifi`, LGPL for some transitive packages). These are compatible with installing unmodified packages from PyPI.

The local `ca-bundle.pem` combines `certifi`'s MPL-2.0 certificate data with the local mitmproxy CA certificate. It is generated on the operator's machine, ignored by Git, and never distributed.

Review this section, and add a `NOTICE` file or bundled license texts, before any change that redistributes third-party code. Examples include vendoring a module, publishing a container image, shipping a frozen executable, or attaching dependency wheels to a release. Apache-2.0 packages that ship a `NOTICE` file, and MPL-2.0 or LGPL packages that are modified, carry extra obligations in that case.

## Temporary Headroom JSON replacement

On 2026-12-15 we replaced the Headroom profile's `orjson` 3.13.0 dependency following the
[critical vulnerability disclosure](https://blog.trailofbits.com/2026/12/10/unpatched-critical-vulnerabilities-in-orjson/)
covering [PYSEC-2026-4403](https://osv.dev/vulnerability/PYSEC-2026-4403),
[PYSEC-2026-4404](https://osv.dev/vulnerability/PYSEC-2026-4404),
[PYSEC-2026-4405](https://osv.dev/vulnerability/PYSEC-2026-4405) and
[PYSEC-2026-4406](https://osv.dev/vulnerability/PYSEC-2026-4406).
Combined and compression-only modes run Headroom, which checks for `orjson` at startup.
The DLP-only runtime has no such dependency.

The Headroom lock installs [meteorjson](https://pypi.org/project/meteorjson/3.13.0/) and
`meteorjson-orjson` 0.1.0 (MPL-2.0). The shim redirects imports during Python startup.
`scripts/compile-locks.sh` excludes the upstream distribution from Headroom resolution
because the shim alone would leave the vulnerable package installed. The clean-install
tests check both distribution absence and the active serializer and parser.
No audit exception is required.

For an existing installation, finish active sessions, stop the stack with `agent-dlp stop`,
then rerun `bash install.sh` to synchronize the lock and start fresh processes.

Maintainers should review Headroom's dependency at each upgrade and migrate off the
shim before Trail of Bits' maintenance window ends on **2027-05-31**. Remove the
extra and resolver exclusion together, update the install check, regenerate the
locks and repeat the dependency audit and protocol tests.

## Triage and release decisions

For each finding, record its advisory ID, affected profiles and versions, severity and source, exposure in the deployed stack, and the remediation owner. Update the dependency or its parent, regenerate constraints, and rerun the affected checks. Treat an audit execution failure as a failed check and resolve it before release.

Any accepted high or critical finding requires explicit maintainer approval and a documented advisory ID, owner, rationale, mitigation, and expiry. Review approved exceptions on dependency updates and at expiry. Active exceptions are configured under `[tool.quality-gate.audit_exceptions]` in `pyproject.toml`, and `quality_gate.py` fails closed once an exception passes its expiry date.

## Approved exceptions and excluded profiles

- **`dlp` profile (approved time-bounded exception, expires `2027-03-31`):** Resolves Tornado 6.5.10 through `mitmproxy==12.3.1` (`tornado<=6.5.10,>=6.5.0`). The DLP audit reported `CVE-2026-116577`, `CVE-2026-115927`, `CVE-2026-116578`, and `CVE-2026-126347` (fixed in Tornado `6.6` / `6.6.1`).
  - **Owner:** Maintainer (approved `2026-11-28`)
  - **Exposure & mitigation:** `agent-dlp-proxy` launches `mitmdump` only (never `mitmweb`, which is the component that uses Tornado); Tornado is not imported at runtime.
  - **Expiry & reevaluation trigger:** Expires `2027-03-31` (enforced by `quality_gate.py`), or earlier upon any `mitmproxy` release supporting `tornado>=6.6.1`. [mitmproxy release metadata](https://pypi.org/project/mitmproxy/12.3.1/)
  - **P3-01 reevaluation (2026-11-30):** The newest published mitmproxy version was still 12.3.1 and its upstream project metadata capped Tornado at 6.5.10. The DLP lock therefore retains Tornado 6.5.10 with the existing expiry. Before expiry, verify a compatible release or obtain a new maintainer decision. [PyPI release history](https://pypi.org/project/mitmproxy/#history) [Upstream dependency declaration](https://github.com/mitmproxy/mitmproxy/blob/v12.3.1/pyproject.toml)
  - **D8 reevaluation & renewal (2026-12-02):** Verified against PyPI JSON metadata that `mitmproxy==12.3.1` remains the latest release and continues to cap `tornado<=6.5.10,>=6.5.0`, and `pip-audit` still reports the same four unreachable CVEs (`CVE-2026-116577`, `CVE-2026-115927`, `CVE-2026-116578`, `CVE-2026-126347`). Renewed the time-bounded exception by 90 days to `2027-03-31` (still removed early upon any `mitmproxy` release supporting `tornado>=6.6.1`).
- **`prose` profile (excluded from first qualified release):** The previously pinned `prose` extra resolved Transformers 4.57.6 (due to `optimum-onnx==0.1.0` requiring `transformers<4.58`), which triggered nine audit records across six IDs (PYSEC-2025-217, PYSEC-2026-2288, PYSEC-2026-2289, PYSEC-2026-2290, PYSEC-2026-3929, and PYSEC-2026-4174). Per `STAB-04`, the `prose` extra, `constraints/prose.txt`, `./install.sh --with-prose`, and the CI `prose` audit job are removed/disabled for the initial qualified release. [Optimum ONNX release](https://pypi.org/project/optimum-onnx/0.1.0/), [Transformers advisory](https://osv.dev/vulnerability/PYSEC-2026-4174)

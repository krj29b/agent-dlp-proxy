# Runtime dependency audits

CI installs and audits the supported runtime profiles from PyPI on Linux. Each audit checks the installed direct and transitive Python packages, fails on findings or audit errors, and retains an inventory of the resolved package versions.

| Profile | Runtime | Constraint file | Status |
| --- | --- | --- | --- |
| Default DLP and mitmdump | `.venv`, Python 3.12 | `constraints/dlp.txt` | Supported (time-bounded exception for unreachable Tornado `6.5.10` CVEs; expires `2026-12-31`) |
| Headroom proxy | `.headroom-venv`, Python 3.11 | `constraints/headroom.txt` | Supported (`0` findings) |
| DLP with prose NER (`prose` extra) | — | — | **Excluded** from the first qualified release |

Run `quality_gate.py --audit` with the quality environment's Python to audit the two installed runtime environments on the current machine. Windows and macOS can resolve platform-specific packages that the Linux jobs do not install. OS packages, model weights, code vendored into wheels, and vulnerabilities absent from the PyPI advisory service are outside this check.

The installer and CI use the same version constraints. Regenerate the constraints after changing runtime dependencies, then review the diff and run integration and audit checks. Constraints pin versions with platform markers. Package availability and wheel hashes depend on the index, and package builds may differ across platforms.

```bash
uv pip compile --universal --python-version 3.12 pyproject.toml --no-annotate --no-header -o constraints/dlp.txt
uv pip compile --universal --python-version 3.11 --group headroom --no-annotate --no-header -o constraints/headroom.txt
```

## Triage and release decisions

For each finding, record its advisory ID, affected profiles and versions, severity and source, exposure in the deployed stack, and the remediation owner. Update the dependency or its parent, regenerate constraints, and rerun the affected checks. Treat an audit execution failure as a failed check and resolve it before release.

Any accepted high or critical finding requires explicit maintainer approval and a documented advisory ID, owner, rationale, mitigation, and expiry. Review approved exceptions on dependency updates and at expiry. Active exceptions are configured under `[tool.quality-gate.audit_exceptions]` in `pyproject.toml`, and `quality_gate.py` fails closed once an exception passes its expiry date.

## Approved exceptions and excluded profiles

- **`dlp` profile (approved time-bounded exception, expires `2026-12-31`):** Resolves Tornado 6.5.10 through `mitmproxy==12.3.1` (`tornado<=6.5.10,>=6.5.0`). The DLP audit reported `CVE-2026-116577`, `CVE-2026-115927`, `CVE-2026-116578`, and `CVE-2026-126347` (fixed in Tornado `6.6` / `6.6.1`).
  - **Owner:** Maintainer (approved `2026-11-28`)
  - **Exposure & mitigation:** `agent-dlp-proxy` launches `mitmdump` only (never `mitmweb`, which is the component that uses Tornado); Tornado is not imported at runtime.
  - **Expiry & reevaluation trigger:** Expires `2026-12-31` (enforced by `quality_gate.py`), or earlier upon any `mitmproxy` release supporting `tornado>=6.6.1`. [mitmproxy release metadata](https://pypi.org/project/mitmproxy/12.3.1/)
- **`prose` profile (excluded from first qualified release):** The previously pinned `prose` extra resolved Transformers 4.57.6 (due to `optimum-onnx==0.1.0` requiring `transformers<4.58`), which triggered nine audit records across six IDs (PYSEC-2025-217, PYSEC-2026-2288, PYSEC-2026-2289, PYSEC-2026-2290, PYSEC-2026-3929, and PYSEC-2026-4174). Per `STAB-04`, the `prose` extra, `constraints/prose.txt`, `./install.sh --with-prose`, and the CI `prose` audit job are removed/disabled for the initial qualified release. [Optimum ONNX release](https://pypi.org/project/optimum-onnx/0.1.0/), [Transformers advisory](https://osv.dev/vulnerability/PYSEC-2026-4174)

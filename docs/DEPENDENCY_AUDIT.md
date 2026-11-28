# Runtime dependency audits

CI installs and audits three profiles from PyPI on Linux. Each audit checks the installed direct and transitive Python packages, fails on findings or audit errors, and retains an inventory of the resolved package versions.

| Profile | Runtime | Constraint file |
| --- | --- | --- |
| Default DLP and mitmdump | `.venv`, Python 3.12 | `constraints/dlp.txt` |
| DLP with prose NER | `.venv` with the `prose` extra, Python 3.12 | `constraints/prose.txt` |
| Headroom proxy | `.headroom-venv`, Python 3.11 | `constraints/headroom.txt` |

Run `quality_gate.py --audit` with the quality environment's Python to audit the two installed runtime environments on the current machine. An installed prose extra is included in the local `.venv` audit. Windows and macOS can resolve platform-specific packages that the Linux jobs do not install. OS packages, model weights, code vendored into wheels, and vulnerabilities absent from the PyPI advisory service are outside this check.

The installer and CI use the same version constraints. Regenerate the constraints after changing runtime dependencies, then review the diff and run integration and audit checks. Constraints pin versions with platform markers. Package availability and wheel hashes depend on the index, and package builds may differ across platforms.

```bash
uv pip compile --universal --python-version 3.12 pyproject.toml --no-annotate --no-header -o constraints/dlp.txt
uv pip compile --universal --python-version 3.12 --extra prose pyproject.toml --no-annotate --no-header -o constraints/prose.txt
uv pip compile --universal --python-version 3.11 --group headroom --no-annotate --no-header -o constraints/headroom.txt
```

## Triage and release decisions

For each finding, record its advisory ID, affected profiles and versions, severity and source, exposure in the deployed stack, and the remediation owner. Update the dependency or its parent, regenerate constraints, and rerun the affected checks. Treat an audit execution failure as a failed check and resolve it before release.

Any accepted high or critical finding requires explicit maintainer approval and a documented advisory ID, owner, rationale, mitigation, and expiry. Review approved exceptions on dependency updates and at expiry. The current audit applies zero suppressions.

## Open findings

The default DLP and prose profiles resolve Tornado 6.5.10 through mitmproxy 12.3.1. The DLP audit reported CVE-2026-116577, CVE-2026-115927, CVE-2026-116578, and CVE-2026-126347. The newest fix recommended by the audit is Tornado 6.6.1. The launcher runs `mitmdump`. The previous advisory job skipped these findings based on `mitmweb` exposure. Keep release blocked until a compatible fixed dependency passes the audit or a maintainer approves a time-limited exception. [mitmproxy release metadata](https://pypi.org/project/mitmproxy/12.3.1/)

The audit of the pinned prose requirements also flagged Transformers 4.57.6 under PYSEC-2025-217, PYSEC-2026-2288, PYSEC-2026-2289, PYSEC-2026-2290, PYSEC-2026-3929, and PYSEC-2026-4174. The audit returned nine records across these six IDs. The currently published Optimum ONNX dependency range rules out Transformers 5.10 or later. Resolve the ONNX compatibility constraint and rerun the installed prose audit before accepting this profile for release. [Optimum ONNX release](https://pypi.org/project/optimum-onnx/0.1.0/), [Transformers advisory](https://osv.dev/vulnerability/PYSEC-2026-4174)

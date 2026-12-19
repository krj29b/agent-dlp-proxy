# Maintenance operations and cadence

[Documentation index](../README.md) · [Release checklist](release-checklist.md) · [Dependency audit](../security/dependency-audit.md)

This guide defines the routine maintenance operations that keep dependencies, qualification baselines, documentation, and security gates healthy between releases (`P3-08`).

## Automated weekly qualification

[CI](../../.github/workflows/ci.yml) runs on a weekly schedule (`0 6 * * 1` UTC, Monday 06:00 UTC) and on manual `workflow_dispatch`. In addition to the standard PR matrix (four-platform quality gate, clean-install matrix, full-stack integration, upgrade/rollback, reproducible build, and `dlp`/`headroom` dependency audits), scheduled and manually dispatched runs execute the **`weekly-qualification`** job:

- **P2 stability smoke:** `.venvs/runtime/bin/python -m benchmarks.stability --profile smoke` (concurrent soak, SSE churn, addon fault handling, bounded rolling logs, and lifecycle locking).
- **P2 benchmark smoke:** `.venvs/runtime/bin/python -m benchmarks.runner --samples 5 --warmup 1` (deterministic offline corpus).
- **Property-based fuzzing:** `.venvs/runtime/bin/python -m benchmarks.property_fuzz --cases 500` (zero-dependency seeded fuzzing of `dlp/types.py` span resolution and `dlp/sse.py` arbitrary chunk splitting and single-pass JSON restoration).
- **Benchmark unit suites:** `.venvs/runtime/bin/python -m unittest benchmarks.test_stability benchmarks.test_profile -v`.

Reports are retained for 14 days as the `weekly-p2-qualification` CI artifact.

## Routine maintenance cadence

| Cadence | Task | Commands / references |
| --- | --- | --- |
| **Weekly** (after scheduled CI) | Inspect scheduled CI failures, newly disclosed PyPI advisories, and `WARN: pip-audit exception ... expires` notices (emitted within 14 days of expiry by [quality_gate.py](../../scripts/quality_gate.py)). | GitHub Actions `CI` workflow; `.venvs/quality/bin/python scripts/quality_gate.py --audit` |
| **Monthly** (or on CVE) | Refresh runtime and quality dependency pins in `pyproject.toml`, recompile universal hash-pinned locks, verify licenses and SBOMs, and update [dependency-audit.md](../security/dependency-audit.md). Track the temporary `meteorjson` Headroom shim before **2027-05-31**. | `bash scripts/compile-locks.sh update` && `bash scripts/compile-locks.sh check` |
| **Per minor release / quarterly** | Prune resolved or obsolete workarounds from [dead-ends.md](dead-ends.md) while retaining still-active platform/library pitfalls. | Review [dead-ends.md](dead-ends.md) in a dedicated `docs:` PR |
| **Per minor release / corpus change** | Re-verify or refresh [benchmarks/regression-baseline.toml](../../benchmarks/regression-baseline.toml) using controlled alternating trials on a dedicated machine. | See [performance regression qualification](../qualification/performance-regressions.md#controlled-timing-comparison) |
| **Per release** | Re-audit `README.md`, [architecture.md](architecture.md), [threat-model.md](../security/threat-model.md), and [dependency-audit.md](../security/dependency-audit.md) against `main`. Local Markdown file and heading-anchor integrity is enforced automatically by `check_doc_links()` in `scripts/quality_gate.py`. | See [release checklist](release-checklist.md) |

## On-demand deep assurance (Tier 2 / 3)

For high-impact changes to `dlp/types.py`, `dlp/sse.py`, `dlp/policy.py`, or `proxy/addon.py`, maintainers can run deeper local checks outside the default PR gate:

```bash
# Extended property-based fuzzing with a custom seed
.venvs/runtime/bin/python -m benchmarks.property_fuzz --cases 2000 --seed 20261220

# Extended stability soak profile
.venvs/runtime/bin/python -m benchmarks.stability --profile soak --output-dir .build/soak
```

Optional mutation testing (for example `mutmut` targeting `src/agent_dlp/dlp/types.py` or `src/agent_dlp/dlp/sse.py`) should be run in a disposable local virtualenv rather than added to `constraints/quality.txt`, keeping the default quality toolchain compact and deterministic.

# Next Actions — Stabilization and Release Qualification

**Project:** `agent-dlp-proxy`  
**Status:** Proposed; immediate execution priority  
**Priority:** Release blocking; stabilization before further P2/P3 feature work  
**Review baseline:** `0d96327` (November 28, 2026; last revision substantiated in the preceding review)  
**Related plans:** [P0](P0_PLAN.md) · [P1](P1_PLAN.md) · [P2](P2_PLAN.md) · [P3](P3_PLAN.md)

## 1. Objective

Convert the recent rapid implementation progress into a stable, independently reproducible, explicitly scoped release candidate. Restore cross-platform CI, resolve dependency blockers, verify the implemented P0 and P1 requirements, and restrict supported provider integrations to an authorized scope.

Do not treat new files, passing local tests, documentation, or an implemented feature as evidence that a milestone is release-qualified. Preserve the existing architecture and prefer small corrective changes over redesigns.

**Immediate decision:** Pause unrelated feature development on the stable branch. Continue only stabilization, security remediation, qualification, documentation corrections and the minimum release engineering necessary for the first qualified baseline.

## 2. Starting point and limitations

The preceding static review identified the following conditions. They are historical observations, not assertions about the current HEAD. Revalidate every item at the start of execution.

| Area | Last observed state | Required next step |
|---|---|---|
| CI | Latest visible run failed; macOS, Windows and dependency audit failures reported | Retrieve exact run and job diagnostics; reproduce and correct |
| Dependencies | Unresolved Tornado and Transformers findings reported | Confirm affected installed versions, applicable advisories and remediation |
| P0 | Core hardening, threat model and integration tests substantially implemented | Trace requirements to passing tests and review evidence |
| P1 | Unified CLI, configurable runtime, modes, installer and diagnostics implemented | Qualify lifecycle and clean-install behavior on supported platforms |
| P2 | Synthetic diagnostics and concurrency coverage started | Preserve and use as qualification evidence; defer broad optimization |
| P3 | Constraints, security policy and documentation started | Establish minimal versioned baseline; defer full maturity program |
| Provider compliance | Subscription/OAuth and Antigravity questions unresolved | Establish authorization and supported scope before release |

The previous review could not access all GitHub job logs or run the full stack. Exact CI root causes are unknown. Do not invent diagnoses, dependency versions, CVE identifiers, test paths, or successful results. Record missing evidence as such.

## 3. Execution rules

- Refresh the repository state and record the actual full commit SHA before changing anything.
- Preserve all P0 security invariants and existing documented P1 behavior unless a deliberate, documented support restriction is required.
- Do not weaken coverage thresholds, type checks, complexity limits, dependency audits or regression tests to obtain a green badge.
- No silent fallback from a protected operating mode to unprotected operation.
- Never introduce real secrets, customer data, authentication tokens, certificate private keys or unsanitized traffic into test fixtures, logs or CI artifacts.
- Use synthetic offline provider fixtures by default. Any live compatibility testing must be performed only by an eligible, authorized maintainer through a documented permitted interface; absence of live evidence must be disclosed.
- Make one bounded engineering change per review unit. Include a failing regression test where practical, the minimal fix, passing verification and documentation updates where relevant.
- Do not reset or rewrite shared branch history, delete unrelated work, merge changes, publish releases, change repository permissions or approve risk exceptions without appropriate maintainer authorization.
- Keep `AGENTS.md` requirements, exception register and `DEAD_ENDS.md` accurate. Record meaningful unsuccessful approaches, not every routine debugging attempt.

## 4. Work breakdown

### STAB-01 — Refresh baseline and establish a failure ledger

**Priority:** Immediate  
**Effort:** S  
**Depends on:** None

- [ ] Record current branch, full SHA, relevant tags, working-tree status and latest CI run IDs.
- [ ] Inspect changes since the previous review baseline, including any work that already resolves the reported blockers.
- [ ] Read current `AGENTS.md`, CI workflows, dependency constraints, threat model, security policy and P0–P3 requirements.
- [ ] Retrieve exact failure annotations and job logs for all failed required checks. If unavailable, document the access restriction and reproduce using the workflow's documented environment.
- [ ] Classify failures as product defect, test defect, platform/environment issue, dependency advisory, infrastructure issue or unknown.
- [ ] Record one issue per distinct root cause with an owner, affected configurations, evidence, proposed action and status.
- [ ] Create a stabilization branch or equivalent review workflow based on the current approved revision. Preserve unrelated changes.

**Acceptance:** Every required failed or missing check is represented in the ledger with reproducible evidence or an explicit evidence blocker. No obsolete finding is reopened without confirming that it still applies.

### STAB-02 — Enforce stable integration boundaries

**Priority:** Immediate  
**Effort:** S–M  
**Depends on:** STAB-01

- [ ] Identify the stable branch, required CI checks and merge authority.
- [ ] Propose branch protection or a ruleset requiring pull requests and successful required checks where repository settings permit.
- [ ] Require checks on the final merge revision or equivalent merge-queue revision; prevent stale successful checks from qualifying newer changes.
- [ ] Make job names stable and unambiguous; ensure required jobs cannot be silently skipped or converted into non-blocking checks.
- [ ] Require independent review for security-sensitive changes when another qualified reviewer is available. If not available, document the limitation and use separate review passes and reproducible evidence; do not claim independent review.
- [ ] If hosted enforcement is unavailable, document an explicit manual merge gate and obtain maintainer agreement. Record the weaker enforcement as a residual risk.

**Acceptance:** A failed or missing mandatory check prevents release qualification. Stable-branch integration is governed by an enforced rule or an explicitly documented manual gate. No accidental feature merge can qualify a release.

### STAB-03 — Restore cross-platform quality gates

**Priority:** Release blocking  
**Effort:** M–L (dependent on actual root causes)  
**Depends on:** STAB-01; coordinate with STAB-02

- [ ] Reproduce macOS and Windows failures using the exact workflow commands, dependency inputs and interpreter versions where possible.
- [ ] Distinguish product failures from platform-specific test assumptions (paths, subprocess lifecycle, temporary directories, shell behavior, permissions and encoding).
- [ ] Fix the underlying defect or incorrect test assumption; preserve assertions on platform-independent security and correctness properties.
- [ ] Run focused regression tests, then the complete required quality gate for each affected platform.
- [ ] Verify Linux x86-64, ARM64 Linux, macOS and Windows to the extent advertised by the current repository. Explicitly narrow the support matrix if a platform cannot be qualified.
- [ ] Address actionable workflow runtime deprecations and cache issues without introducing unrelated toolchain changes. Do not conflate warnings with demonstrated failure causes.

**Acceptance:** Every required quality job passes on the exact candidate revision across the declared platform matrix. A rerun alone is not adequate evidence of a fix for a reproducible defect. Unresolved flaky tests remain blockers when they cover mandatory guarantees.

### STAB-04 — Remediate dependency audit blockers

**Priority:** Release blocking  
**Effort:** M–L  
**Depends on:** STAB-01; parallel with STAB-03

- [ ] Inventory resolved dependencies for default DLP, optional prose and Headroom runtimes, plus the applicable combined deployment profiles.
- [ ] Confirm the reported Tornado and Transformers findings against current advisory records and installed versions. Record advisory identifiers, affected ranges, fixed versions and relevant dependency chains.
- [ ] Prefer supported upstream fixes or compatible dependency upgrades. Re-resolve constraints, test affected profiles and record resulting versions.
- [ ] If no compatible fix exists, consider disabling or excluding the affected optional profile from the supported release. Ensure the restriction is enforced and documented, not just a warning.
- [ ] Run dependency audits on the actual installed environments and retain sanitized reports. Do not assume auditing only direct dependencies or one environment covers the entire stack.
- [ ] For any proposed exception, document advisory applicability, exposure, mitigation, owner, expiry and reevaluation trigger; require explicit approval. An exception cannot waive a mandatory P0 security invariant.
- [ ] Capture dependency license and notice obligations for the intended distribution scope; defer full supply-chain automation to P3 where appropriate.

**Acceptance:** No unresolved release-blocking advisory in a supported runtime. Every exception is narrowly scoped, evidence-backed, approved and time bounded. Audit execution failures are not counted as clean results. Dependency changes pass all relevant regressions.

### STAB-05 — Qualify P0 security and correctness

**Priority:** Release blocking  
**Effort:** M–L  
**Depends on:** STAB-01; final qualification after STAB-03/04

Create a requirement-to-evidence matrix using the actual `P0_PLAN.md` invariants and acceptance criteria. For each requirement, record implementation location, regression test, applicable modes/platforms, result, candidate SHA and reviewer.

- [ ] Verify strict explicit-policy validation and startup readiness on invalid configuration.
- [ ] Verify that protected requests are sanitized before forwarding or rejected on required processing failure.
- [ ] Verify DLP-before-compression ordering using a synthetic upstream receiver; demonstrate that detected sensitive fixture values do not reach the compression stage or upstream in protected modes.
- [ ] Verify mapping isolation and authorized local restoration with concurrent synthetic flows, fragmented streaming events, cancellation and cleanup.
- [ ] Verify that statistics and diagnostic failures do not weaken protection or retain sensitive contents.
- [ ] Verify documented handling of unsupported traffic, modes and bounded state; accurately describe where protection does not apply.
- [ ] Run existing full-stack tests for each supported runtime combination. Extend only where required acceptance criteria lack evidence.
- [ ] Review actual behavior against the threat model and documented protection boundary.

**Acceptance:** All applicable P0 requirements have passing evidence and a documented review outcome. A successful mocked test cannot be represented as live-client or production compatibility evidence. Unsupported protection guarantees are not advertised.

### STAB-06 — Resolve provider compliance and authentication scope

**Priority:** Release blocking  
**Effort:** S–M for assessment; external confirmation may take longer  
**Depends on:** STAB-01; parallel with technical stabilization

- [ ] Create or update a provider compatibility/compliance matrix by provider, official client, authentication type, transport, operating mode and applicable terms.
- [ ] Verify current official provider terms and documented gateway interfaces; record source URLs, access dates and the applicable product/account scope.
- [ ] Distinguish a documented API-based integration from subscription-authenticated, payload-transforming proxy operation. Do not infer permission for the latter from general enterprise proxy documentation.
- [ ] Mark each integration as documented/authorized, unresolved, prohibited, or unsupported. Obtain clarification from providers where necessary; do not describe absence of a response as approval.
- [ ] Restrict unconfirmed or prohibited integrations from the supported release and ensure the restriction is enforced in configuration, launchers and diagnostics. Specifically reassess Antigravity and subscription/OAuth paths identified in the earlier review.
- [ ] Confirm that request processing preserves provider safety controls, authentication restrictions, usage accounting and service limits. No feature may bypass account eligibility or required protective controls.
- [ ] Publish accurate documentation of supported interfaces, privacy limitations, acceptable use and third-party obligations. Avoid claims of blanket terms compliance or GDPR certification.

**Acceptance:** Every advertised integration has a documented, defensible authorization basis and qualification evidence. Unknown or prohibited configurations cannot be presented as supported. If external clarification is unavailable, qualify a narrower authorized scope rather than delaying indefinitely or assuming permission.

**Note:** This task is a contractual and operational review, not a formal legal opinion. Seek qualified legal advice when necessary for commercial distribution.

### STAB-07 — Qualify P1 installation and lifecycle

**Priority:** Release blocking for advertised capabilities  
**Effort:** M–L  
**Depends on:** STAB-03/04; coordinate with STAB-05/06

- [ ] Test a clean installation from documented prerequisites on each declared platform and supported deployment profile, with no developer-specific cache or environment assumptions.
- [ ] Verify the documented management CLI, backward-compatible launchers, configuration precedence, mode selection, status, statistics and shutdown behavior.
- [ ] Confirm diagnostics identify missing runtimes, invalid configuration, unavailable ports and unavailable services without disclosing sensitive information.
- [ ] Test partial startup failure, repeated start/stop, process ownership checks and cleanup. Verify unrelated processes are not stopped.
- [ ] Test upgrade, rollback/recovery and uninstall for supported paths. Preserve user-owned configuration and data unless removal is explicit and authorized.
- [ ] Verify that no failed install, upgrade, startup or dependency issue silently downgrades a protected mode.
- [ ] Record exact commands, platform versions, outputs and candidate SHA. Correct onboarding docs to match verified behavior.

**Acceptance:** A fresh user can follow the documented process without undocumented intervention on every advertised platform/profile. Recovery behavior and limitations are explicit. Unqualified upgrade or optional profiles are excluded from claims until verified.

### STAB-08 — Establish a qualified release baseline

**Priority:** Final stabilization gate  
**Effort:** M  
**Depends on:** STAB-02 through STAB-07

- [ ] Select an immutable candidate SHA and a proposed version according to the current versioning policy. Do not invent a release number or publish a tag without authorization.
- [ ] Capture exact runtime dependency inputs and resolved inventory, interpreter versions and supported configuration matrix sufficient to reproduce the candidate installation.
- [ ] Execute all mandatory checks on that SHA, including quality, security, dependency, integration, installation and applicable offline protocol checks.
- [ ] Rehearse distribution and installation from the intended release artifact or pinned source revision, not just a working checkout.
- [ ] Prepare release notes, known limitations, unsupported configurations, recovery instructions and a sanitized evidence manifest.
- [ ] Perform a final review of scope, claims and open blockers. Obtain maintainer approval before tagging or publication.
- [ ] Record how the candidate can be reconstructed, how users can verify its identity, and which full P3 guarantees (such as signed provenance) remain deferred.

**Acceptance:** An approved candidate is identifiable, reproducible within its declared scope, has complete mandatory evidence and no unresolved release blockers. A change to the candidate SHA invalidates qualification until affected checks are rerun and mandatory candidate-level gates are satisfied.

## 5. Execution order and dependencies

```text
STAB-01  Baseline + failure ledger
    |
    +--> STAB-02  Integration controls ------------------+
    +--> STAB-03  Cross-platform CI -----+                |
    +--> STAB-04  Dependency remediation +--> STAB-05 ---+|
    |                                    +--> STAB-07 --++
    +--> STAB-06  Provider scope ------------------------+|
                                                         vv
                                                STAB-08 candidate
                                                         |
                                         Maintainer release decision
                                                         |
                                         Resume remaining P2 / P3
```

Independent investigation can run in parallel. Avoid overlapping edits to dependency files, workflows or shared configuration without coordination. The final P0/P1 qualification must use the resolved dependency and provider scope of the release candidate.

Relative effort labels are planning estimates, not elapsed-time promises: S = bounded investigation/change, M = moderate implementation and verification, L = multi-component or cross-platform work. External provider responses are not under project control.

## 6. Suggested pull requests

| PR | Proposed title | Scope |
|---|---|---|
| 1 | `chore: document stabilization baseline and required checks` | Ledger, support scope, proposed integration controls |
| 2+ | `fix(ci): resolve <confirmed platform failure>` | One root cause per PR where practical |
| 3+ | `fix(deps): remediate <confirmed advisory>` | Coherent dependency update and regressions |
| 4 | `test(security): qualify remaining P0 invariants` | Evidence gaps and narrowly targeted fixes |
| 5 | `fix(compliance): restrict unconfirmed provider configurations` | Enforced support scope and docs |
| 6 | `test(install): qualify supported lifecycle paths` | Clean install, recovery, shutdown and docs |
| 7 | `chore(release): record qualified baseline evidence` | Candidate inventory, notes and release gate |

Split further if a PR is difficult to review. Do not force artificial line-count limits or unrelated edits into one change. A commit should explain the reason for the change, not merely list files modified. Each PR should state verification commands, results, remaining uncertainty and any compatibility/security impact.

## 7. Evidence and tracking

Proposed files; reuse existing equivalents instead of creating duplicate documentation:

```text
NEXT_ACTIONS_PLAN.md
STABILIZATION_STATUS.md
docs/
  qualification/
    p0-requirements.md
    p1-qualification.md
    provider-scope.md
    release-evidence.md
```

Use these states consistently:

| State | Meaning |
|---|---|
| Not started | No implementation or evidence yet |
| In progress | Work or investigation underway |
| Implemented | Code or documentation exists |
| Verified | Defined acceptance tests pass within a stated scope |
| Blocked | Required input, remediation or evidence unavailable |
| Release-qualified | Verified on the immutable candidate and all applicable release gates pass |
| Out of scope | Explicitly excluded from supported release; rationale documented |

A missing test, skipped mandatory job, unavailable log or undocumented exception is not a pass. Track evidence per candidate, not per general milestone.

Minimal evidence record:

```yaml
candidate_sha: <full-git-sha>
requirement: <P0/P1/STAB requirement ID>
platform: <OS, architecture, interpreter versions>
profile: <runtime profile and operating mode>
verification: <command or review procedure>
result: <pass|fail|blocked|not-applicable>
evidence: <CI run/artifact/review reference>
limitations: <scope and missing evidence>
reviewed_by: <authorized reviewer>
```

Record only sanitized evidence. Explain every `not-applicable` result and obtain appropriate review. Keep credentials, private configuration and user traffic out of release artifacts.

## 8. Release gate — definition of done

- [ ] Actual current repository baseline and candidate SHA recorded.
- [ ] All failed mandatory CI checks investigated and resolved for the declared platform matrix.
- [ ] All required quality, dependency and regression jobs pass on the exact candidate.
- [ ] P0 acceptance criteria verified; no weakened protection invariants.
- [ ] Advertised P1 installation, configuration, mode and lifecycle contracts verified.
- [ ] All deployed runtime profiles audited; no unresolved release-blocking advisory or unapproved exception.
- [ ] Provider authorization scope documented and enforced; unresolved configurations excluded from supported release.
- [ ] Mandatory tests have no unexplained skips, flaky results or missing evidence.
- [ ] Stable branch merge/release governance implemented or documented with explicit limitations.
- [ ] Versioned or SHA-pinned installation is reproducible in a clean environment within the declared scope.
- [ ] Release evidence, known limitations, recovery guidance and documentation match the candidate.
- [ ] Maintainer has approved release; no external publication occurs without authorization.

**Stop rule:** If any mandatory gate fails, do not publish or represent the candidate as stable. Fix the issue, or explicitly narrow optional support scope where that preserves all required guarantees; then requalify the resulting candidate. Never narrow a mandatory security invariant merely to obtain a passing release gate.

## 9. After stabilization

Resume P2 with benchmark harness and synthetic workload corpus first, followed by detection accuracy, latency/resource baselines, compression effectiveness and stability testing. Optimize only measured bottlenecks. Carry forward the stable candidate as the comparison baseline.

Continue P3 with full dependency locking, provenance, formal compatibility policy and maintenance automation. Do not duplicate already verified stabilization work. A qualified baseline is not a claim that P2 or P3 is complete, nor does it constitute independent security certification or comprehensive legal compliance.

## 10. First execution task for a coding agent

Start with **STAB-01 only**. Read the current repository instructions and previous plans, inspect the actual HEAD and CI results, produce a sanitized failure ledger and identify the smallest next independently reviewable change. Do not implement the whole roadmap in a single session or commit. If the current revision already resolves a listed issue, attach evidence and move to the next genuine blocker. If evidence is unavailable, mark it blocked and continue with independent work.

**Success criterion:** The next milestone is not another feature or a larger codebase. It is a qualified, reproducible release whose stated security, usability and compatibility guarantees are backed by evidence.

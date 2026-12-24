# First-run measurements

[Quick start](../../README.md#quick-start) ? [Installation tests](p1-qualification.md) ? [Troubleshooting](../guides/getting-started.md#first-run-problems)

## What changed

From a verified, extracted source archive with Bash and uv available, the original combined-mode instructions used four commands for installation, a PATH change, the doctor probe and status. The [quick start](../../README.md#quick-start) now uses two. Invoking the checkout launcher avoids selecting a different installation on PATH. The status command checks readiness and runs the existing isolated protocol probe. This change reduces manual steps. We have no evidence yet of a download or installation speedup.

## Automated baseline

Each row represents one successful combined-mode run on 2026-12-24 with uv 0.13.5, an empty managed Python directory and package caching disabled. Times are cumulative seconds from the first installer stage through the completion message and the first successful doctor protocol report. The latter includes intervening test harness checks. The checkout and archive jobs used commit `715bc53` except for the macOS run from [PR #152](https://github.com/krj29b/agent-dlp-proxy/pull/152).

| Runner and input | Installed and started | Through probe |
| --- | ---: | ---: |
| [Linux x64, CI-built source archive](https://github.com/krj29b/agent-dlp-proxy/actions/runs/51537578058/job/159278446731) | 26.8 | 33.0 |
| [Linux x64, checkout](https://github.com/krj29b/agent-dlp-proxy/actions/runs/51537578058/job/159278446418) | 29.7 | 37.6 |
| [Linux ARM64, checkout](https://github.com/krj29b/agent-dlp-proxy/actions/runs/51537578058/job/159278446791) | 21.8 | 25.3 |
| [Windows x64, checkout](https://github.com/krj29b/agent-dlp-proxy/actions/runs/51537578058/job/159278446776) | 68.5 | 76.9 |
| [macOS ARM64, checkout](https://github.com/krj29b/agent-dlp-proxy/actions/runs/51525392219/job/159238794387) | 38.3 | 46.5 |

Runner setup, prerequisite installation, release verification, extraction and reading time are excluded. The [clean-install test](../../tests/test_install.sh) uses isolated ports, CA and state directories. It now checks the three documented status lines before modifying PATH and prints `install_seconds` and `through_probe_seconds` for combined mode. Timing belongs to the test harness only.

## Shortened path on Windows

A fresh Windows x64 extraction of `715bc53` with the updated smoke test in Git Bash took 175 seconds through installation and 196 seconds through the new status probe. The check confirmed readiness, protection on mapped routes and passing functional health before the PATH change. This single local run used different hardware and network conditions from hosted CI. It measures the two-command path with preinstalled Git Bash and uv.

## Independent onboarding pilot

No independent results have been collected. The discovery target is five consenting developers, including Windows and a Unix-like platform. Track Windows, macOS and Linux separately. All three are untested by independent participants. Use the same verified release containing the new instructions for each trial.

1. Give each participant the release assets, reviewed tag and commit, [verification guide](../reference/release-verification.md#verify-a-tagged-release) and README. Start timing before prerequisite setup. Record verification and extraction time separately.
2. Ask the participant to choose a masking mode, install and reach both readiness and a passing local probe. Count shell commands, retries and requests for help. Record the first blocking stage even when installation never completes.
3. Ask what the probe demonstrates and which traffic the proxy can miss. Check whether the participant distinguishes mapped traffic from system-wide protection. Finish by stopping the stack. No live agent session or API key is required.
4. Publish only aggregate counts by platform, time to first success, unaided successes, assistance, incomplete attempts, recurring blockers and scope comprehension. Collect no raw logs, local paths, credentials or prompts.

Track missing prerequisites, archive selection, package downloads, launcher conflicts, occupied ports and probe failures as separate categories. Their frequency is unknown. Revisit native PowerShell installation only if the pilot shows Git Bash prevents onboarding. Until then, Windows uses the same installer and dependency locks as Linux and macOS.

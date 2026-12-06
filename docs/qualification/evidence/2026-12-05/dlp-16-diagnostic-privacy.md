# DLP-16 diagnostic privacy qualification

## Proxy and dependency artifacts

The Windows loopback check passed in DLP-only and combined mode with Python 3.12 for the proxy and 3.11 for Headroom. Each mode used a fresh synthetic sensitive marker. An accepted request restored the marker in the local client response. The mock provider received the sanitized request. A malformed request containing the marker returned a fixed local HTTP 422 and generated a Python stack trace in the fixture.

The regression checks service and dependency logs, statistics, the stack trace, and other files left in the isolated fixture. It checks UTF-8 and both UTF-16 byte orders. Python audit hooks also inspect named files in the fixture immediately before removal or replacement. A separate positive control verifies that the detector flags a discarded marker. The subprocesses restrict Python socket connections and name lookups to loopback and include blocked lookup targets in the artifact scan. The production fixture settings keep Headroom offline with telemetry disabled and mitmdump flow detail off.

The audit hook covers path-based Python removal and replacement calls inside the fixture. The remaining observation gaps include directory-descriptor-relative operations, truncation in place, OS delete-on-close, native code, and compressed or encrypted artifacts. The stack trace contains Python frames. Native process dumps need host-level verification.

Run the two regression checks from the repository root with the pinned runtime and Headroom environments installed.

```powershell
.venvs/runtime/Scripts/python.exe -m unittest `
  tests.test_integration.FullStackTests.test_transient_artifact_detector_flags_discarded_canaries `
  tests.test_integration.FullStackTests.test_diagnostic_artifacts_exclude_original_after_shutdown
```

### Hosted CI results

On December 5, 2026, the three jobs for PR #72 checked out the same GitHub-generated merge commit, `6cd8169adaee0af9a3872271d09fdff095028652`, from PR head `c70399ebe3309bfbb90a22b026ef554529f96c66`. The job logs confirm that the transient-artifact detector and the end-to-end artifact regression both passed on each platform. The end-to-end regression exercises DLP-only and combined mode.

| Runner | Result | Job |
| --- | --- | --- |
| `ubuntu-latest` | All 25 full-stack integration tests passed, including both DLP-16 regressions. | [Linux full-stack integration](https://github.com/krj29b/agent-dlp-proxy/actions/runs/47573386095/job/145841120965) |
| `macos-latest` | Both DLP-16 regressions passed. | [macOS diagnostic privacy](https://github.com/krj29b/agent-dlp-proxy/actions/runs/47573386095/job/145841121079) |
| `windows-2025` | Both DLP-16 regressions passed. | [Windows diagnostic privacy](https://github.com/krj29b/agent-dlp-proxy/actions/runs/47573386095/job/145841121262) |

## Agent transcript observation

Codex CLI 0.172.0 on Windows completed a synthetic turn against a local Responses SSE fixture in each of two runs. Each run used an empty isolated `CODEX_HOME`, a read-only agent sandbox, disabled analytics and OpenTelemetry export, and a synthetic prompt passed on stdin. The prompt and reply used distinct synthetic markers. Both runs emitted the reply marker on stdout. This direct loopback check isolates the client's storage behavior from proxy restoration.

| Client settings | Session files | Files containing the prompt marker after exit | Files containing the reply marker after exit |
| --- | ---: | --- | ---: |
| Default session persistence | 1 | Session JSONL, `state_5.sqlite-wal`, `thread_history_1.sqlite-wal` | 2 |
| `codex exec --ephemeral` | 0 | None observed in the isolated Codex home | 0 |

The ephemeral observation applies to this client version, command, and directory. Terminal capture, external collectors, other invocation modes, and Claude Code require their own checks. The production proxy does not manage those stores.

## Deployment sign-off

Use a staging account with the candidate build, production-equivalent host policies and client configuration, and fresh synthetic markers. Record the candidate SHA, platform, dependency and agent versions, enabled collectors, and the owner of each retention policy. Record counts and artifact classes in shared evidence and keep any raw artifacts in restricted staging storage.

1. **Native dumps.** Check the effective OS and third-party crash policies for the running service images and the agent. Record whether each can create or upload a dump. If enabled, reproduce a controlled failure in an isolated staging instance, keep the resulting dump private, and verify its destination, access permissions, upload policy, and deletion. Whole-process dumps can contain originals while a request or restored response is in memory. Treat such dumps as sensitive diagnostic data and keep them out of routine support exports.
2. **Temporary files.** Observe service and agent file activity through the success, failure, and shutdown windows with an approved host-level file monitor. Include native writes, paths outside the service state directory, and files removed or replaced before shutdown. Arrange inspection at write or close time when files are short-lived. Verify that prohibited files contain no original markers.
3. **Collectors and outbound diagnostics.** Inventory active telemetry, crash reporting, and endpoint collectors. Use an approved staging sink or the collector's own export queue to verify what is collected and sent during the test. Verify that prohibited diagnostic payloads exclude originals and record where allowed artifacts are stored, who can read them, how long they are kept, and who deletes copies or backups.
4. **Agent retention.** Repeat with each agent and invocation mode deployed. Use distinct markers for the submitted input and the intentionally restored output so their persistence can be attributed separately. Inspect transcripts, databases and sidecars, terminal capture, tool logs, sync, and backups. Verify the configured permissions, retention, and deletion behavior for each store.

On the Windows verification host, the visible Windows Error Reporting `LocalDumps` registry configuration had no global dump values. Its application-specific entries were for OpenVPN. This observation covers the visible registry configuration. Native service dumps and external collectors were outside the executed checks.

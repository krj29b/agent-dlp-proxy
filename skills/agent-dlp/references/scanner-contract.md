# Local scanner contract

Run the trusted CLI on the machine that holds the input. Pass the approved
file path as one argument after `--` and quote it for the shell. Use
`--stdin` instead of a path for a bounded stream from a local tool. Both
commands accept up to 8 MiB of UTF-8 text. File input must be a regular file.

| Command | Output |
| --- | --- |
| `agent-dlp scan --json -- <file>` | Schema version 1 JSON with `status`, `decision`, `summary`, `findings`, and `errors`. Findings contain an input ID, category, action, and one-based line number. |
| `agent-dlp sanitize -- <file>` | UTF-8 text with detected spans replaced by `[REDACTED:CATEGORY]` markers. Bound the text returned to context even when sanitization succeeds. |

| Exit code | Handling |
| --- | --- |
| `0` | Scan completed with `allow`, or sanitization completed. Results depend on the enabled detectors. |
| `1` | Scan found data to redact. For sanitization, treat this reserved policy-block status as a denial. |
| `2` | Usage, configuration, policy, or execution error. Check the safe diagnostic. |
| `3` | Input was unreadable, unsupported, or too large. Select a smaller or supported non-sensitive input, or use synthetic data. |

For JSON reports, check the schema version, completion status, decision,
and `summary.truncated`. A truncated report gives a total count and a partial
findings list. Treat a missing or invalid report, an unknown schema, or
`deny` or `indeterminate` as insufficient to proceed with sensitive input.
Check the sanitizer exit status before using its output. Use a safe
alternative when processing is denied or fails, and disclose any incomplete
automated check. Both commands can run with the stack stopped.

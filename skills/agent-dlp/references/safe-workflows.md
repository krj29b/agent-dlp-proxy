# Data-minimization workflows

Choose the smallest approved source before running the local scanner.

| Input | Workflow |
| --- | --- |
| Configuration and environment files | Start from an example config or schema. Compare key names locally and report only relevant missing or unexpected keys. Use synthetic values to reproduce parsing issues. |
| Logs | Filter locally by time window, component, and event type. Scan the selected input or sanitize it locally before inspecting a bounded excerpt. |
| Database or customer exports | Start with schema, counts, or synthetic rows that reproduce the failure. If actual values are needed and approved, reduce the selected rows and columns locally before scanning or sanitizing. |
| Diffs | Start with changed filenames or a diff summary. Select the relevant files and hunks locally, then sanitize before returning any potentially sensitive patch text. |

Keep raw inputs within local tools and outside tool output returned to the
model. A detector can miss data, including organization-specific confidential
content. Apply data minimization even when a scan returns zero findings.

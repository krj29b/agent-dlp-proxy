---
name: targeted-testing
description: Plan and run focused regression tests for agent-dlp-proxy changes.
---

From the repository root, run `python scripts/select_tests.py --dry-run`.
Include committed branch changes with `--base main` or the appropriate base ref.
Review the plan and repeat with `--run` to execute through the project runtime.

See docs/development/test-impact-map.md for direct class/method selection and mapping rules.
Run broader checks when shared behavior or security invariants are affected.
Run the full required validation in AGENTS.md before commit.

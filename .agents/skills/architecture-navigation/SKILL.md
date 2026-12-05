---
name: architecture-navigation
description: Locate agent-dlp-proxy module owners, Python symbols, callers, tests, and design documentation.
---

Read docs/development/architecture-map.md to find the owner and relevant design documents.
From the repository root, use `python scripts/repo_map.py src/agent_dlp/dlp/engine.py --symbol SessionVault`
to locate definitions without importing the module. Pass multiple files or omit
`--symbol` to list module functions, classes, and class members.
Use `rg -n 'SessionVault' src/ tests/` for callers and associated tests.
Read the relevant source ranges and update the map if ownership changes.

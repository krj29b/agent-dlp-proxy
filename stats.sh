#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
python=.venvs/runtime/bin/python
if [[ -x .venvs/runtime/Scripts/python.exe ]]; then python=.venvs/runtime/Scripts/python.exe; fi
exec "$python" -P -m agent_dlp.stack.manager stats "$@"

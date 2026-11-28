#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
python=.venv/bin/python
if [[ -x .venv/Scripts/python.exe ]]; then python=.venv/Scripts/python.exe; fi
exec "$python" stack.py stats "$@"

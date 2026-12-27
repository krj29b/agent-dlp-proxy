#!/usr/bin/env bash
set -euo pipefail

stack_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -x "$stack_dir/.venvs/runtime/Scripts/python.exe" ]]; then
    if command -v cygpath >/dev/null 2>&1; then
        export MSYS2_ARG_CONV_EXCL='*'
    fi
    exec "$stack_dir/.venvs/runtime/Scripts/python.exe" -P -m agent_dlp "$@"
fi
python="$stack_dir/.venvs/runtime/bin/python"
if [[ ! -x "$python" ]]; then
    printf 'agent-dlp: The DLP runtime is missing. Run ./install.sh.\n' >&2
    exit 3
fi
exec "$python" -P -m agent_dlp "$@"

#!/usr/bin/env bash
set -euo pipefail

stack_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -x "$stack_dir/.venv/Scripts/python.exe" ]]; then
    if command -v cygpath >/dev/null 2>&1; then
        script="$(cygpath -am "$stack_dir/agent_dlp.py")"
        export MSYS2_ARG_CONV_EXCL='*'
    else
        script="$stack_dir/agent_dlp.py"
    fi
    exec "$stack_dir/.venv/Scripts/python.exe" "$script" "$@"
fi
python="$stack_dir/.venv/bin/python"
if [[ ! -x "$python" ]]; then
    printf 'agent-dlp: The DLP runtime is missing. Run ./install.sh.\n' >&2
    exit 3
fi
exec "$python" "$stack_dir/agent_dlp.py" "$@"

#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
    printf '%s\n' 'Usage: run-agent.sh <codex|claude|agy> [args...]' >&2
    exit 2
fi

agent="$1"
shift

case "$agent" in
    codex|claude|agy) ;;
    *)
        printf 'Unsupported agent: %s (expected: codex, claude, agy)\n' "$agent" >&2
        exit 2
        ;;
esac

if ! command -v "$agent" >/dev/null 2>&1; then
    printf 'Agent "%s" was not found in PATH.\n' "$agent" >&2
    exit 127
fi

stack_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
python="$stack_dir/.venv/bin/python"
if [[ -x "$stack_dir/.venv/Scripts/python.exe" ]]; then
    python="$stack_dir/.venv/Scripts/python.exe"
fi

launch_settings="$(PYTHONIOENCODING=utf-8 "$python" "$stack_dir/stack.py" ensure --agent-env)"
proxy="${launch_settings%%$'\n'*}"
bundle="${launch_settings#*$'\n'}"
if [[ -z "$proxy" || ! -r "$bundle" ]]; then
    printf 'Could not read proxy settings or CA bundle.\n' >&2
    exit 1
fi
if command -v cygpath >/dev/null 2>&1; then
    bundle="$(cygpath -am "$bundle")"
fi

status=0
(
    export HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy"
    export NO_PROXY=localhost,127.0.0.1
    export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" no_proxy="$NO_PROXY"
    export NODE_EXTRA_CA_CERTS="$bundle" SSL_CERT_FILE="$bundle" REQUESTS_CA_BUNDLE="$bundle"
    "$agent" "$@"
) || status=$?

printf '\n' >&2
"$python" "$stack_dir/stack.py" stats >&2 || true
exit "$status"

# shellcheck shell=bash
# Source this file from .zshrc or .bashrc.
safe-ai() (
    if [ "$#" -eq 0 ]; then
        printf '%s\n' 'Usage: safe-ai <claude|codex> [args...]' >&2
        return 2
    fi
    case "$1" in
        codex|claude) ;;
        *)
            printf 'Unsupported agent: %s (expected: codex, claude)\n' "$1" >&2
            return 2
            ;;
    esac
    stack_dir="${DLP_STACK_DIR:-$HOME/agent-dlp-proxy}"
    python="$stack_dir/.venv/bin/python"
    if [[ -x "$stack_dir/.venv/Scripts/python.exe" ]]; then
        python="$stack_dir/.venv/Scripts/python.exe"
    fi
    launch_settings="$(PYTHONIOENCODING=utf-8 "$python" "$stack_dir/stack.py" agent-env)" || return "$?"
    proxy="${launch_settings%%$'\n'*}"
    bundle="${launch_settings#*$'\n'}"
    if [[ -z "$proxy" || ! -r "$bundle" ]]; then
        printf '%s\n' 'Could not read proxy settings or CA bundle. Run start-stack.sh first.' >&2
        return 1
    fi
    if command -v cygpath >/dev/null 2>&1; then
        bundle="$(cygpath -am "$bundle")"
    fi
    export HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy"
    export NO_PROXY=localhost,127.0.0.1
    export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" no_proxy="$NO_PROXY"
    export NODE_EXTRA_CA_CERTS="$bundle" SSL_CERT_FILE="$bundle" REQUESTS_CA_BUNDLE="$bundle"
    "$@"
)

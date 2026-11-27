# shellcheck shell=bash
# Source this file from .zshrc or .bashrc.
safe-ai() (
    if [ "$#" -eq 0 ]; then
        printf '%s\n' 'Usage: safe-ai <claude|codex|agy> [args...]' >&2
        return 2
    fi
    bundle="${DLP_STACK_DIR:-$HOME/agent-dlp-proxy}/ca-bundle.pem"
    if [ ! -r "$bundle" ]; then
        printf '%s\n' 'Missing CA bundle. Run start-stack.sh first.' >&2
        return 1
    fi
    if command -v cygpath >/dev/null 2>&1; then
        bundle="$(cygpath -am "$bundle")"
    fi
    export HTTP_PROXY=http://127.0.0.1:8080 HTTPS_PROXY=http://127.0.0.1:8080
    export NO_PROXY=localhost,127.0.0.1
    export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" no_proxy="$NO_PROXY"
    export NODE_EXTRA_CA_CERTS="$bundle" SSL_CERT_FILE="$bundle" REQUESTS_CA_BUNDLE="$bundle"
    "$@"
)

#!/usr/bin/env bash
set -euo pipefail

stack_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd -- "$stack_dir"

with_prose=0
with_quality=0
run_tests=1
install_wrappers=1
start_stack=1
recreate=0
bin_dir=""

usage() {
    cat <<'EOF'
Usage: ./install.sh [options]

One-shot installer for agent-dlp-proxy (Windows Git Bash, macOS, Linux).

Options:
  --with-prose     Also install optional Layer 4 prose NER dependencies
  --with-quality   Also install .quality-venv development/lint tools
  --bin-dir DIR    Install PATH wrappers into DIR (default: ~/bin)
  --recreate       Recreate virtual environments from scratch
  --skip-tests     Skip running test_dlp.py after install
  --no-wrappers    Skip installing safe-* PATH wrappers
  --no-start       Skip starting the proxy stack
  -h, --help       Show this help message
EOF
}

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --with-prose) with_prose=1 ;;
        --with-quality) with_quality=1 ;;
        --recreate) recreate=1 ;;
        --skip-tests) run_tests=0 ;;
        --no-wrappers) install_wrappers=0 ;;
        --no-start) start_stack=0 ;;
        --bin-dir)
            if [[ "$#" -lt 2 ]]; then
                printf 'Missing argument for --bin-dir\n' >&2
                exit 2
            fi
            bin_dir="$2"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Unknown option: %s\n\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

is_windows_bash() {
    case "$(uname -s 2>/dev/null || true)" in
        MINGW*|MSYS*|CYGWIN*) return 0 ;;
        *) return 1 ;;
    esac
}

ensure_uv() {
    for candidate in "$HOME/.local/bin" "$HOME/.cargo/bin"; do
        if [[ -d "$candidate" ]]; then
            case ":$PATH:" in
                *":$candidate:"*) ;;
                *) export PATH="$candidate:$PATH" ;;
            esac
        fi
    done

    if command -v uv >/dev/null 2>&1; then
        return 0
    fi

    printf '[1/6] Installing uv...\n'
    if is_windows_bash && command -v powershell.exe >/dev/null 2>&1; then
        powershell.exe -NoProfile -ExecutionPolicy ByPass -Command 'irm https://astral.sh/uv/install.ps1 | iex'
    elif command -v curl >/dev/null 2>&1; then
        curl -LsSf https://astral.sh/uv/install.sh | sh
    else
        printf 'Could not install uv automatically (neither powershell.exe nor curl found).\n' >&2
        printf 'Install uv from https://docs.astral.sh/uv/getting-started/installation/ and re-run ./install.sh\n' >&2
        exit 1
    fi

    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
    if ! command -v uv >/dev/null 2>&1; then
        printf 'uv was installed but is still not on PATH. Restart your shell and re-run ./install.sh\n' >&2
        exit 1
    fi
}

venv_python() {
    local env_dir="$1"
    if [[ -x "$env_dir/Scripts/python.exe" ]]; then
        printf '%s\n' "$env_dir/Scripts/python.exe"
    elif [[ -x "$env_dir/bin/python" ]]; then
        printf '%s\n' "$env_dir/bin/python"
    else
        return 1
    fi
}

ensure_venv() {
    local env_dir="$1"
    local py_ver="$2"
    shift 2
    if [[ "$recreate" -eq 1 ]]; then
        uv venv "$@" --clear --python "$py_ver" --python-preference only-managed "$env_dir"
    elif ! venv_python "$env_dir" >/dev/null 2>&1; then
        uv venv "$@" --python "$py_ver" --python-preference only-managed "$env_dir"
    fi
}

ensure_uv
printf '[1/6] Using %s\n' "$(uv --version)"

if [[ "$recreate" -eq 1 ]] && dlp_existing="$(venv_python "$stack_dir/.venv" 2>/dev/null)"; then
    "$dlp_existing" "$stack_dir/stack.py" stop >/dev/null 2>&1 || true
fi

printf '[2/6] Ensuring runtime virtual environments...\n'
ensure_venv "$stack_dir/.venv" 3.12 --seed
dlp_python="$(venv_python "$stack_dir/.venv")"
mode="$("$dlp_python" -c 'from runtime_config import load_runtime_config; print(load_runtime_config().mode)')"
if [[ "$mode" != dlp-only ]]; then
    ensure_venv "$stack_dir/.headroom-venv" 3.11
fi
if [[ "$with_quality" -eq 1 ]]; then
    ensure_venv "$stack_dir/.quality-venv" 3.12
fi

printf '[3/6] Installing dependencies...\n'
if [[ "$with_prose" -eq 1 ]]; then
    uv pip install --python "$dlp_python" -r "$stack_dir/pyproject.toml" --extra prose -c "$stack_dir/constraints/prose.txt"
else
    uv pip install --python "$dlp_python" -r "$stack_dir/pyproject.toml" -c "$stack_dir/constraints/dlp.txt"
fi
if [[ "$mode" != dlp-only ]]; then
    headroom_python="$(venv_python "$stack_dir/.headroom-venv")"
    uv pip install --python "$headroom_python" --group headroom -c "$stack_dir/constraints/headroom.txt"
fi

if [[ "$with_quality" -eq 1 ]]; then
    quality_python="$(venv_python "$stack_dir/.quality-venv")"
    uv pip install --python "$quality_python" --group quality
fi

if [[ "$run_tests" -eq 1 ]]; then
    printf '[4/6] Running test suite...\n'
    "$dlp_python" "$stack_dir/test_dlp.py"
else
    printf '[4/6] Skipping test suite (--skip-tests).\n'
fi

if [[ "$install_wrappers" -eq 1 ]]; then
    printf '[5/6] Installing PATH wrappers...\n'
    if [[ -n "$bin_dir" ]]; then
        bash "$stack_dir/install-wrappers.sh" --bin-dir "$bin_dir"
    else
        bash "$stack_dir/install-wrappers.sh"
    fi
else
    printf '[5/6] Skipping PATH wrappers (--no-wrappers).\n'
fi

if [[ "$start_stack" -eq 1 ]]; then
    printf '[6/6] Starting proxy stack...\n'
    "$dlp_python" "$stack_dir/stack.py" ensure
else
    printf '[6/6] Skipping stack startup (--no-start).\n'
fi

cat <<'EOF'

Done! Open a new terminal (or run `source ~/.bashrc`), then use:
  agent-dlp run codex      # or claude / agy
  agent-dlp stats --watch
  agent-dlp stop
EOF

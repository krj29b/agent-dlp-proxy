#!/usr/bin/env bash
set -euo pipefail

stack_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd -- "$stack_dir"
if command -v cygpath >/dev/null 2>&1; then
    stack_dir="$(cygpath -am "$stack_dir")"
fi

with_quality=0
run_tests=1
install_wrappers=1
start_stack=1
recreate=0
bin_dir=""
update_path=1

usage() {
    cat <<'EOF'
Usage: ./install.sh [options]

One-shot installer for agent-dlp-proxy (Windows Git Bash, macOS, Linux).

Options:
  --with-quality   Also install .venvs/quality development/lint tools
  --bin-dir DIR    Install PATH wrappers into DIR (default: ~/bin)
  --no-path-update Install wrappers without modifying shell profiles or Windows User PATH
  --recreate       Recreate virtual environments from scratch
  --skip-tests     Skip running tests/test_dlp.py after install
  --no-wrappers    Skip installing safe-* PATH wrappers
  --no-start       Skip starting the proxy stack
  -h, --help       Show this help message
EOF
}

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --with-prose)
            printf '%s\n' '--with-prose is excluded from this release due to unresolved upstream Transformers/Optimum ONNX advisories. See docs/security/dependency-audit.md.' >&2
            exit 2
            ;;
        --with-quality) with_quality=1 ;;
        --recreate) recreate=1 ;;
        --skip-tests) run_tests=0 ;;
        --no-wrappers) install_wrappers=0 ;;
        --no-path-update) update_path=0 ;;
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
    local created=0
    if [[ ! -e "$env_dir" && ! -L "$env_dir" ]]; then created=1; fi
    if [[ "$recreate" -eq 1 ]]; then
        created=1
        uv venv "$@" --clear --python "$py_ver" --python-preference only-managed "$env_dir"
    elif ! venv_python "$env_dir" >/dev/null 2>&1; then
        uv venv "$@" --python "$py_ver" --python-preference only-managed "$env_dir"
    fi
    if [[ "$created" -eq 1 ]]; then
        "$(venv_python "$env_dir")" -IS "$stack_dir/scripts/installation.py" record "${env_dir##*/}"
    fi
}

ensure_uv
printf '[1/6] Using %s\n' "$(uv --version)"

# The process registry stays in the checkout even when service state is redirected.
if [[ -e "$stack_dir/logs/processes.json" ]] &&
   { [[ "$recreate" -eq 1 ]] || ! venv_python "$stack_dir/.venvs/runtime" >/dev/null; }; then
    if ! dlp_existing="$(venv_python "$stack_dir/.venvs/runtime" || venv_python "$stack_dir/.venv")" ||
        ! PYTHONPATH="$stack_dir/src${PYTHONPATH:+:$PYTHONPATH}" "$dlp_existing" -m agent_dlp.stack.manager stop; then
        printf '%s\n' 'Could not stop the installed stack. Resolve the failure before recreating its environments.' >&2
        exit 1
    fi
fi

printf '[2/6] Ensuring runtime virtual environments...\n'
ensure_venv "$stack_dir/.venvs/runtime" 3.12
dlp_python="$(venv_python "$stack_dir/.venvs/runtime")"
mode="$(PYTHONPATH="$stack_dir/src${PYTHONPATH:+:$PYTHONPATH}" "$dlp_python" -c 'from agent_dlp.config import load_runtime_config; print(load_runtime_config().mode)')"
if [[ "$mode" != dlp-only ]]; then
    ensure_venv "$stack_dir/.venvs/headroom" 3.12 --no-project
fi
if [[ "$with_quality" -eq 1 ]]; then
    ensure_venv "$stack_dir/.venvs/quality" 3.12
fi

printf '[3/6] Installing dependencies...\n'
uv pip sync --require-hashes --only-binary :all: --strict --python "$dlp_python" "$stack_dir/constraints/dlp.txt"
# Only the uv release that matches the pinned build backend contains it. Others download it with a checked hash.
if ! uv pip install --offline --no-deps --python "$dlp_python" -e "$stack_dir" 2>/dev/null; then
    uv pip install --no-deps --build-constraints "$stack_dir/constraints/build.txt" --python "$dlp_python" -e "$stack_dir"
fi
if [[ "$mode" != dlp-only ]]; then
    headroom_python="$(venv_python "$stack_dir/.venvs/headroom")"
    uv pip sync --require-hashes --only-binary :all: --strict --python "$headroom_python" "$stack_dir/constraints/headroom.txt"
fi

if [[ "$with_quality" -eq 1 ]]; then
    quality_python="$(venv_python "$stack_dir/.venvs/quality")"
    uv pip sync --require-hashes --only-binary :all: --strict --python "$quality_python" "$stack_dir/constraints/quality.txt"
fi

if [[ "$run_tests" -eq 1 ]]; then
    printf '[4/6] Running test suite...\n'
    "$dlp_python" -m tests.test_dlp
else
    printf '[4/6] Skipping test suite (--skip-tests).\n'
fi

if [[ "$install_wrappers" -eq 1 ]]; then
    printf '[5/6] Installing PATH wrappers...\n'
    wrapper_args=(--bin-dir "${bin_dir:-${BIN_DIR:-$HOME/bin}}")
    if [[ "$update_path" -eq 0 ]]; then
        wrapper_args+=(--no-path-update)
    fi
    bash "$stack_dir/install-wrappers.sh" "${wrapper_args[@]}"
else
    printf '[5/6] Skipping PATH wrappers (--no-wrappers).\n'
fi

if [[ "$start_stack" -eq 1 ]]; then
    printf '[6/6] Starting proxy stack...\n'
    "$dlp_python" -m agent_dlp.stack.manager ensure
else
    printf '[6/6] Skipping stack startup (--no-start).\n'
fi

if [[ "$install_wrappers" -eq 0 ]]; then
    printf '\nDone. Run %q -m agent_dlp --help to manage this checkout.\n' "$dlp_python"
elif [[ "$update_path" -eq 0 ]]; then
    printf '\nDone. Add the wrapper directory to PATH for this session, or invoke the wrappers by path.\n'
else
    cat <<'EOF'

Done! Open a new terminal (or run `source ~/.bashrc`), then use:
  agent-dlp run codex      # or claude
  agent-dlp stats --watch
  agent-dlp stop
EOF
fi

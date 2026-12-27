#!/usr/bin/env bash
set -euo pipefail

stack_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
bin_dir="${BIN_DIR:-$HOME/bin}"
update_path=1
action=install

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --bin-dir)
            if [[ "$#" -lt 2 ]]; then
                printf 'Missing argument for --bin-dir\n' >&2
                exit 2
            fi
            bin_dir="$2"
            shift
            ;;
        --preview-removal|--remove-wrappers)
            if [[ "$action" != install ]]; then
                printf 'Choose only one removal operation.\n' >&2
                exit 2
            fi
            if [[ "$1" == --preview-removal ]]; then action=preview; else action=remove; fi
            ;;
        --no-path-update) update_path=0 ;;
        *)
            printf 'Unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
    shift
done

install_sh_wrapper() {
    local quoted_command
    printf -v quoted_command '%q ' "$@"
    cat <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec $quoted_command"\$@"
EOF
    printf '\0'
}

install_cmd_launcher() {
    printf '@echo off\r\nif not exist "%s\\.venvs\\runtime\\Scripts\\python.exe" (\r\n    >&2 echo agent-dlp: The DLP runtime is missing. Run ./install.sh.\r\n    exit /b 3\r\n)\r\n"%s\\.venvs\\runtime\\Scripts\\python.exe" -P -m agent_dlp %s%%*\r\n' \
        "$win_stack" "$win_stack" "$*${1:+ }"
    printf '\0'
}

render_launchers() {
    install_sh_wrapper "$stack_dir/agent-dlp.sh"
    for agent in codex claude opencode; do
        install_sh_wrapper "$stack_dir/agent-dlp.sh" run --legacy-wrapper "$agent" --
    done
    install_sh_wrapper "$stack_dir/stats.sh"
    install_sh_wrapper "$stack_dir/stop-stack.sh"

    if command -v cygpath >/dev/null 2>&1; then
        local win_stack
        win_stack="$(cygpath -aw "$stack_dir")"
        install_cmd_launcher
        for agent in codex claude opencode; do
            install_cmd_launcher run --legacy-wrapper "$agent" --
        done
        printf '@echo off\r\n"%s\\.venvs\\runtime\\Scripts\\python.exe" -P -m agent_dlp.stack.manager stats %%*\r\n' \
            "$win_stack"
        printf '\0'
        printf '@echo off\r\n"%s\\.venvs\\runtime\\Scripts\\python.exe" -P -m agent_dlp.stack.manager stop %%*\r\n' \
            "$win_stack"
        printf '\0'
    fi
}

python="${AGENT_DLP_INSTALL_PYTHON:-$stack_dir/.venvs/runtime/bin/python}"
if [[ -z "${AGENT_DLP_INSTALL_PYTHON:-}" && -x "$stack_dir/.venvs/runtime/Scripts/python.exe" ]]; then
    python="$stack_dir/.venvs/runtime/Scripts/python.exe"
fi
if [[ ! -x "$python" ]]; then
    printf 'Set AGENT_DLP_INSTALL_PYTHON to a Python 3.12+ executable or install the runtime first.\n' >&2
    exit 3
fi
render_launchers | "$python" -IS "$stack_dir/scripts/installation.py" "$action" "$bin_dir"
if [[ "$action" != install ]]; then exit 0; fi

chmod +x \
    "$stack_dir/agent-dlp.sh" \
    "$stack_dir/stats.sh" \
    "$stack_dir/stop-stack.sh"

ensure_line() {
    local file="$1"
    local line="$2"
    touch "$file"
    if ! grep -Fqx "$line" "$file"; then
        printf '\n%s\n' "$line" >> "$file"
    fi
}

if [[ "$update_path" -eq 1 ]]; then
    case ":$PATH:" in
        *":$bin_dir:"*) ;;
        *)
            printf -v quoted_bin '%q' "$bin_dir"
            path_line="export PATH=$quoted_bin:\$PATH"
            ensure_line "$HOME/.bashrc" "$path_line"
            if [ -f "$HOME/.zshrc" ]; then
                ensure_line "$HOME/.zshrc" "$path_line"
            fi
            ;;
    esac

    if [ -f "$HOME/.bash_profile" ]; then
        ensure_line "$HOME/.bash_profile" 'if [ -r "$HOME/.bashrc" ]; then . "$HOME/.bashrc"; fi'
    fi
fi

if command -v cygpath >/dev/null 2>&1 && command -v powershell.exe >/dev/null 2>&1; then
    win_bin="$(cygpath -aw "$bin_dir")"

    if [[ "$update_path" -eq 1 ]]; then
        WIN_BIN_DIR="$win_bin" powershell.exe -NoProfile -Command '
        $dir = $env:WIN_BIN_DIR.TrimEnd("\")
        $current = [Environment]::GetEnvironmentVariable("Path", "User")
        $entries = @()
        if ($current) { $entries = $current -split ";" | Where-Object { $_ } }
        $exists = $entries | Where-Object { $_.TrimEnd("\") -ieq $dir }
        if (-not $exists) {
            $updated = (@($dir) + $entries) -join ";"
            [Environment]::SetEnvironmentVariable("Path", $updated, "User")
            Write-Output "Added $dir to Windows User PATH."
        } else {
            Write-Output "Windows User PATH already contains $dir."
        }
    '
    fi
fi

printf 'Installed wrappers in %s: agent-dlp, safe-codex, safe-claude, safe-opencode, safe-ai-stats, safe-ai-stop\n' "$bin_dir"

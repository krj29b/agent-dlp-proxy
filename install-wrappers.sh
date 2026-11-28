#!/usr/bin/env bash
set -euo pipefail

stack_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
bin_dir="${BIN_DIR:-$HOME/bin}"
update_path=1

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
        --no-path-update) update_path=0 ;;
        *)
            printf 'Unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
    shift
done

mkdir -p "$bin_dir"
chmod +x \
    "$stack_dir/agent-dlp.sh" \
    "$stack_dir/run-agent.sh" \
    "$stack_dir/codex.sh" \
    "$stack_dir/claude.sh" \
    "$stack_dir/stats.sh" \
    "$stack_dir/start-stack.sh" \
    "$stack_dir/stop-stack.sh"

install_sh_wrapper() {
    local name="$1"
    local target="$2"
    local dest="$bin_dir/$name"
    local quoted_target
    printf -v quoted_target '%q' "$target"
    cat > "$dest" <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec $quoted_target "\$@"
EOF
    chmod +x "$dest"
}

install_sh_wrapper agent-dlp "$stack_dir/agent-dlp.sh"
install_sh_wrapper safe-codex "$stack_dir/codex.sh"
install_sh_wrapper safe-claude "$stack_dir/claude.sh"
install_sh_wrapper safe-ai-stats "$stack_dir/stats.sh"
install_sh_wrapper safe-ai-stop "$stack_dir/stop-stack.sh"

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
    win_stack="$(cygpath -aw "$stack_dir")"
    win_bin="$(cygpath -aw "$bin_dir")"

    printf '@echo off\r\nif not exist "%s\\.venv\\Scripts\\python.exe" (\r\n    >&2 echo agent-dlp: The DLP runtime is missing. Run ./install.sh.\r\n    exit /b 3\r\n)\r\n"%s\\.venv\\Scripts\\python.exe" "%s\\agent_dlp.py" %%*\r\n' \
        "$win_stack" "$win_stack" "$win_stack" > "$bin_dir/agent-dlp.cmd"
    for agent in codex claude; do
        printf '@echo off\r\npowershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%s\\run-agent.ps1" %s %%*\r\n' \
            "$win_stack" "$agent" > "$bin_dir/safe-$agent.cmd"
    done
    printf '@echo off\r\n"%s\\.venv\\Scripts\\python.exe" "%s\\stack.py" stats %%*\r\n' \
        "$win_stack" "$win_stack" > "$bin_dir/safe-ai-stats.cmd"
    printf '@echo off\r\n"%s\\.venv\\Scripts\\python.exe" "%s\\stack.py" stop %%*\r\n' \
        "$win_stack" "$win_stack" > "$bin_dir/safe-ai-stop.cmd"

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

printf 'Installed wrappers in %s: agent-dlp, safe-codex, safe-claude, safe-ai-stats, safe-ai-stop\n' "$bin_dir"

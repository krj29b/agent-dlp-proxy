#!/usr/bin/env bash
set -euo pipefail

# Run after the DLP-only clean install in a disposable GitHub-hosted VM.
configured=unverified
default=unverified
report() {
    printf '{"finding":"DLP-15","commit":"%s","image":"%s","run_attempt":"%s","checkout_relative":"%s","default":"%s"}\n' \
        "$GITHUB_SHA" "${ImageVersion:-unknown}" "$GITHUB_RUN_ATTEMPT" "$configured" "$default" \
        > "$RUNNER_TEMP/dlp15-posix.json"
    printf 'DLP-15 CA key access: checkout-relative **%s**, default **%s**\n' \
        "$configured" "$default" >> "$GITHUB_STEP_SUMMARY"
}
trap report EXIT

check_key() {
    local key="$1" owner probe_uid status=0
    owner="$(id -u)" || return
    probe_uid="$(id -u nobody)" || return
    if [[ "$probe_uid" == 0 || "$probe_uid" == "$owner" || ! -f "$key" ]]; then
        return 3
    fi
    # Open only. The subshell closes the descriptor without reading key bytes.
    ( : < "$key" ) || return 3
    sudo -n -u nobody /usr/bin/perl -MFcntl=O_RDONLY -MErrno=EACCES,EPERM -e '
        exit 3 unless $> == $ARGV[0];
        sysopen(my $control, "/bin/sh", O_RDONLY) or exit 3;
        close $control;
        exit 41 if sysopen(my $key, $ARGV[1], O_RDONLY);
        exit 42 if $! == EACCES || $! == EPERM;
        exit 3;
    ' "$probe_uid" "$key" || status=$?
    case "$status" in
        41) printf '%s' fail ;;
        42) printf '%s' pass ;;
        *) return 3 ;;
    esac
}

configured="$(check_key "$PWD/.build/p1-install/ca/mitmproxy-ca.pem")" || configured=unverified

# Use the runner account's actual home and let the normal launcher select the CA path.
default_key="$HOME/.mitmproxy/mitmproxy-ca.pem"
if [[ ! -e "$default_key" && ! -L "$default_key" ]]; then
    config=.build/p1-install/default-ca.toml
    awk '!/^ca_dir[[:space:]]*=/' agent-dlp.toml > "$config"
    python=.venvs/runtime/bin/python
    if "$python" -m agent_dlp --config-file "$config" start; then
        default="$(check_key "$default_key")" || default=unverified
    fi
    "$python" -m agent_dlp --config-file "$config" stop
fi

[[ "$configured" == pass && "$default" == pass ]]

#!/usr/bin/env bash
set -euo pipefail

# Use a disposable checkout with both historical tags available.
mode=${1:-combined}
case "$mode" in
    combined|dlp-only) ;;
    *) printf 'Usage: bash scripts/test-upgrade.sh [combined|dlp-only]\n' >&2; exit 2 ;;
esac
include_legacy="${UPGRADE_INCLUDE_LEGACY:-1}"
case "$include_legacy" in
    0|1) ;;
    *) printf 'UPGRADE_INCLUDE_LEGACY must be 0 or 1, got %s\n' "$include_legacy" >&2; exit 2 ;;
esac
candidate=$(git rev-parse --verify HEAD)
previous=$(git describe --tags --abbrev=0 --first-parent --match 'v[0-9]*' "$candidate^")
if [[ -n $(git status --porcelain) || -e .venvs || -e .venv || -e .headroom-venv || -e logs ||
      -e agent-dlp.toml || -e dlp-policy.toml || -e .build/p3-upgrade ]]; then
    printf 'Run the upgrade test from a disposable clean checkout.\n' >&2
    exit 2
fi

fixture=.build/p3-upgrade
ca="$fixture/home/.mitmproxy"
mkdir -p "$fixture/expected"
cat > agent-dlp.toml <<EOF
mode = "$mode"

[proxy]
port = 28080

[headroom]
anthropic_port = 28781
openai_port = 28782
google_port = 28783

[paths]
ca_dir = "$ca"
state_dir = "$fixture/state"
routes_files = ["$fixture/operator-routes.toml"]
EOF
printf '[deny_terms]\nfixture = ["synthetic upgrade canary"]\n' > dlp-policy.toml
cat > "$fixture/operator-routes.toml" <<'EOF'
schema_version = 1

[[routes]]
host = "gateway.example.org"
path_pattern = "/v1/responses"
backend = "openai"
EOF

export UV_NO_CONFIG=1
python=''
installer=(bash install.sh --recreate --no-wrappers --skip-tests)
run_cli() {
    if [[ -f agent_dlp.py ]]; then
        "$python" agent_dlp.py "$@"
    else
        "$python" -m agent_dlp "$@"
    fi
}
trap 'if [[ -f logs/processes.json && -x "$python" ]]; then run_cli stop; fi' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

checkout_release() {
    local runtime=.venv
    git switch --detach "$1"
    if grep -Fq '.venvs/runtime' install.sh; then runtime=.venvs/runtime; fi
    python="$runtime/bin/python"
    if command -v cygpath >/dev/null 2>&1; then python="$runtime/Scripts/python.exe"; fi
}

check_ready() {
    local expected_version=$1 actual
    actual=$(run_cli --version)
    if [[ ${actual%$'\r'} != "agent-dlp $expected_version" ]]; then
        printf 'Expected agent-dlp %s, got %s\n' "$expected_version" "$actual" >&2
        return 1
    fi
    run_cli status --json | "$python" -c '
import json, sys
report = json.load(sys.stdin)
actual = (report["state"], report["configured_mode"], report["protection"])
expected = ("READY", sys.argv[1], "enabled_on_mapped_routes")
if actual != expected:
    raise SystemExit(f"Expected {expected!r}, got {actual!r}")
' "$mode"
    run_cli doctor --protocol-probe --json
}

check_preserved() {
    cmp agent-dlp.toml "$fixture/expected/agent-dlp.toml"
    cmp dlp-policy.toml "$fixture/expected/dlp-policy.toml"
    cmp "$fixture/operator-routes.toml" "$fixture/expected/operator-routes.toml"
    diff -qr "$fixture/expected/.mitmproxy" "$ca"
}

check_stopped() {
    [[ ! -e logs/processes.json ]]
    uv run --no-project --python 3.12 -- python -Ic '
import socket
for port in (28080, 28781, 28782, 28783):
    with socket.socket() as sock:
        sock.settimeout(1)
        if sock.connect_ex(("127.0.0.1", port)) == 0:
            raise SystemExit(f"Port {port} still listening")
'
}

fail_dependency_install() {
    if UV_OFFLINE=1 UV_NO_CACHE=1 "${installer[@]}" > "$fixture/failed-install.log" 2>&1; then
        printf 'Expected the offline installation to fail.\n' >&2
        exit 1
    fi
    grep -Fq '[3/6] Installing dependencies' "$fixture/failed-install.log"
    check_stopped
    check_preserved
}

snapshot_expected() {
    test -s "$ca/mitmproxy-ca.pem"
    cp agent-dlp.toml dlp-policy.toml "$fixture/operator-routes.toml" "$fixture/expected/"
    cp -R "$ca" "$fixture/expected/"
}

if [[ "$include_legacy" == 1 ]]; then
    checkout_release v0.1.0
    "${installer[@]}"
    check_ready 0.1.0
    snapshot_expected

    run_cli stop
    check_stopped
    checkout_release v0.2.0
    "${installer[@]}"
    check_ready 0.2.0
    check_preserved

    run_cli stop
    check_stopped
    checkout_release v0.1.0
    "${installer[@]}"
    check_ready 0.1.0
    check_preserved

    run_cli stop
    check_stopped
    checkout_release "$previous"
    "${installer[@]}"
    check_ready "${previous#v}"
    check_preserved
else
    checkout_release "$previous"
    "${installer[@]}"
    check_ready "${previous#v}"
    snapshot_expected
fi

run_cli stop
check_stopped
checkout_release "$candidate"
fail_dependency_install
checkout_release "$previous"
"${installer[@]}"
check_ready "${previous#v}"
check_preserved

run_cli stop
check_stopped
checkout_release "$candidate"
version=$(uv run --no-project --python 3.12 -- python -Ic \
    'from pathlib import Path; import tomllib; print(tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]["version"])')
"${installer[@]}"
check_ready "${version%$'\r'}"
check_preserved
cp logs/processes.json "$fixture/processes-before-failure.json"

# Force a dependency install failure after --recreate has stopped the live stack.
fail_dependency_install

checkout_release "$previous"
"${installer[@]}"
check_ready "${previous#v}"
check_preserved
"$python" -c '
import sys, psutil
from pathlib import Path
try:
    from agent_dlp.stack.state import read_state
except ImportError:
    from stack_state import read_state
for record in read_state(Path(sys.argv[1])).processes:
    try:
        process = psutil.Process(record["pid"])
        if abs(process.create_time() - record["created"]) < 0.01 and process.is_running():
            raise SystemExit(f"Orphaned managed process {process.pid}")
    except psutil.NoSuchProcess:
        pass
' "$fixture/processes-before-failure.json"

run_cli stop
check_stopped
printf 'Upgrade and rollback qualification passed for %s.\n' "$mode"

#!/usr/bin/env bash
set -euo pipefail

# Run from a disposable, clean checkout. The only listeners are on loopback.
mode="${1:-}"
case "$mode" in
    dlp-only|combined) protection=enabled_on_mapped_routes ;;
    compression-only) protection=disabled ;;
    *) printf 'Usage: bash tests/test_install.sh {dlp-only|combined|compression-only}\n' >&2; exit 2 ;;
esac
if [[ -e .venvs || -e .venv || -e .headroom-venv || -e agent-dlp.toml || -e logs || -e .build/p1-install ]]; then
    printf 'Run the installation smoke test in a clean checkout.\n' >&2
    exit 2
fi

fixture=.build/p1-install
wrapper_dir="$PWD/$fixture/wrapper bin"
mkdir -p "$wrapper_dir"
printf 'preserve user data\n' > "$fixture/user-data.txt"
port_offset="${DLP_TEST_PORT_OFFSET:-0}"
proxy_port=$((28080 + port_offset))
anthropic_port=$((28781 + port_offset))
openai_port=$((28782 + port_offset))
google_port=$((28783 + port_offset))
cat > agent-dlp.toml <<EOF
mode = "$mode"

[proxy]
port = $proxy_port

[headroom]
anthropic_port = $anthropic_port
openai_port = $openai_port
google_port = $google_port

[paths]
ca_dir = "$fixture/ca"
state_dir = "$fixture/state"
EOF
cp agent-dlp.toml "$fixture/expected-config.toml"

export UV_NO_CONFIG=1
if [[ "${DLP_TEST_REUSE_UV_CACHE:-0}" != 1 ]]; then
    export UV_NO_CACHE=1
    UV_PYTHON_INSTALL_DIR="$PWD/$fixture/python"
elif [[ -z "${UV_PYTHON_INSTALL_DIR:-}" ]]; then
    UV_PYTHON_INSTALL_DIR="$PWD/$fixture/python"
fi
python=.venvs/runtime/bin/python
headroom_python=.venvs/headroom/bin/python
if command -v cygpath >/dev/null 2>&1; then
    UV_PYTHON_INSTALL_DIR="$(cygpath -am "$UV_PYTHON_INSTALL_DIR")"
    python=.venvs/runtime/Scripts/python.exe
    headroom_python=.venvs/headroom/Scripts/python.exe
fi
export UV_PYTHON_INSTALL_DIR

trap 'if [[ -x "$python" ]]; then "$python" -m agent_dlp stop; fi' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

expect_exit() {
    local expected="$1" result=0
    shift
    "$@" || result=$?
    if [[ "$result" != "$expected" ]]; then
        printf 'Expected exit %s, got %s from %s\n' "$expected" "$result" "$*" >&2
        return 1
    fi
}

check_status() {
    agent-dlp status --json | "$python" -c '
import json, sys
report = json.load(sys.stdin)
actual = (report["state"], report["configured_mode"], report["protection"])
expected = tuple(sys.argv[1:])
if actual != expected:
    raise SystemExit(f"Expected {expected!r}, got {actual!r}")
print(json.dumps(report))
' "$1" "$mode" "$2"
}

uname -sm
uv --version
expect_exit 3 bash ./agent-dlp.sh status
started=$SECONDS
bash ./install.sh --bin-dir "$wrapper_dir" --no-path-update
installed=$SECONDS
if [[ "$mode" == combined ]]; then
    # Match the first-run guide before any PATH change can select another checkout.
    bash ./agent-dlp.sh status --protocol-probe | tee "$fixture/first-probe.txt"
    grep -Eq '^State READY[[:space:]]*$' "$fixture/first-probe.txt"
    grep -Eq '^Protection enabled on mapped routes[[:space:]]*$' "$fixture/first-probe.txt"
    grep -Fq 'Functional DLP health pass (isolated synthetic probe, combined,' "$fixture/first-probe.txt"
    printf 'First run combined install_seconds=%d through_probe_seconds=%d\n' \
        "$((installed - started))" "$((SECONDS - started))"
fi
export PATH="$wrapper_dir:$PATH"
"$python" --version
if [[ "$mode" != dlp-only ]]; then
    "$headroom_python" --version
    "$headroom_python" -I - <<'PY'
from importlib.metadata import PackageNotFoundError, distribution

try:
    distribution("orjson")
except PackageNotFoundError:
    pass
else:
    raise SystemExit("Headroom must not install the upstream orjson distribution")

import orjson
import meteorjson

if orjson.dumps is not meteorjson.dumps or orjson.loads is not meteorjson.loads:
    raise SystemExit("Headroom orjson imports must use meteorjson")
PY
fi
agent-dlp --version
check_status READY "$protection"
agent-dlp config show --json
agent-dlp doctor --protocol-probe --json
expect_exit 2 agent-dlp --mode invalid-p1-fixture doctor --json
agent-dlp start
safe-ai-stats --recent 0
bash install.sh --bin-dir "$wrapper_dir" --no-path-update --skip-tests
check_status READY "$protection"
agent-dlp restart
check_status READY "$protection"
safe-ai-stop
agent-dlp stop
if [[ "$mode" == compression-only ]]; then
    check_status STOPPED disabled
else
    check_status STOPPED unverified
fi
test ! -e logs/processes.json

if [[ "$mode" == dlp-only ]]; then
    test ! -e .venvs/headroom
    expect_exit 3 agent-dlp --mode combined doctor --json
    agent-dlp start
    expect_exit 1 env DLP_MODE=invalid-p1-fixture bash install.sh --recreate --no-start --no-wrappers --skip-tests
    check_status READY "$protection"
    bash install.sh --recreate --no-start --no-wrappers --skip-tests
    agent-dlp doctor --json
    check_status STOPPED unverified
fi
# Exercise the real installer and both launcher formats on each disposable CI host.
printf 'unrelated\n' > "$wrapper_dir/keep"
preview="$(bash install-wrappers.sh --bin-dir "$wrapper_dir" --preview-removal)"
[[ "$preview" == *"Would remove"* && "$preview" == *"Installer-created environment"* ]]
test -f "$wrapper_dir/agent-dlp"
for attempt in 1 2; do
    printf 'Wrapper removal attempt %s\n' "$attempt"
    bash install-wrappers.sh --bin-dir "$wrapper_dir" --remove-wrappers
    test ! -e "$wrapper_dir/agent-dlp"
    test ! -e "$wrapper_dir/agent-dlp.cmd"
    test "$(cat "$wrapper_dir/keep")" = unrelated
    test -x "$python"
done
bash install-wrappers.sh --bin-dir "$wrapper_dir" --no-path-update
cmp agent-dlp.toml "$fixture/expected-config.toml"
test "$(cat "$fixture/user-data.txt")" = 'preserve user data'
printf 'Installation and lifecycle smoke passed for %s.\n' "$mode"

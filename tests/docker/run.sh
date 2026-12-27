#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd -- "$repo_root"

log_dir=".build/docker-tests"
mkdir -p -- "$log_dir"

usage() {
    cat <<'EOF'
Usage: bash tests/docker/run.sh <command> [args]

Commands:
  unit [--case Class[.test_method] ...]
      Run the default unit suite or selected cases with loopback only.
  clean-install [dlp-only|combined|compression-only]
      Build and run clean-room install tests (+ POSIX CA access check in dlp-only).
  integration
      Build and run transport + loopback integration tests inside Linux container.
  opencode <linux-binary>
      Exercise a trusted OpenCode 2.4.5 executable against a loopback provider.
  coding-eval
      Build the offline Codex P04 client, grader and service from local images.
  native-exec
      Check session-free Codex command execution in the local qualification image.
  e2e [combined|dlp-only]
      Run hermetic two-container network-isolation E2E test via Docker Compose.
  prose
      Run opt-in Layer 4 prose NER tests offline against read-only model-cache/.
  all
      Run clean-install (dlp-only), integration, and e2e.
EOF
}

require_docker() {
    # Git Bash and MSYS2 may start without Docker Desktop on PATH.
    if ! command -v docker >/dev/null 2>&1 && command -v cygpath >/dev/null 2>&1; then
        local program_files
        if program_files="$(cygpath -F 38)" && [[ -n "$program_files" ]]; then
            export PATH="$PATH:$program_files/Docker/Docker/resources/bin"
        fi
    fi
    if ! command -v docker >/dev/null 2>&1; then
        printf 'Error: docker CLI not found on PATH.\n' >&2
        exit 1
    fi
    if ! docker info >/dev/null 2>&1; then
        printf 'Error: cannot reach Docker. Check daemon status and permissions with docker info.\n' >&2
        exit 1
    fi
}

run_logged() {
    local name="$1"
    shift
    local stamp log_file
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    log_file="$log_dir/${name}-${stamp}.log"
    printf '==> [%s] logging to %s\n' "$name" "$log_file"
    "$@" 2>&1 | tee "$log_file"
}

run_clean_install() {
    local mode="${1:-dlp-only}"
    case "$mode" in
        dlp-only|combined|compression-only) ;;
        *)
            printf 'Invalid mode: %s (expected dlp-only, combined, or compression-only)\n' "$mode" >&2
            exit 2
            ;;
    esac
    docker build \
        --file tests/docker/Dockerfile.test \
        --target clean-install \
        --tag agent-dlp-test:clean-install \
        .
    docker run --rm -e "INSTALL_MODE=$mode" agent-dlp-test:clean-install
}

build_integration_image() {
    docker build \
        --file tests/docker/Dockerfile.test \
        --target integration \
        --tag agent-dlp-test:integration \
        .
}

run_unit() {
    build_integration_image
    docker run --rm --pull never --network none \
        --cap-drop ALL --security-opt no-new-privileges \
        agent-dlp-test:integration .venvs/runtime/bin/python -m tests.test_dlp --quiet "$@"
}

run_integration() {
    build_integration_image
    docker run --rm agent-dlp-test:integration
}

build_coding_eval() {
    local role base
    for base in "${CODEX_BASE:-dlp-pilot:deps}" agent-dlp-test:integration python:3.12-slim-bookworm; do
        docker image inspect "$base" --format '{{.Id}}' >/dev/null
    done
    for role in client grader service; do
        docker build --network none --pull=false \
            --file tests/docker/Dockerfile.coding-eval --target "$role" \
            --build-arg "CODEX_BASE=${CODEX_BASE:-dlp-pilot:deps}" \
            --tag "agent-dlp-eval:$role" .
    done
}

run_opencode() {
    local binary="${1:-}"
    if [[ ! -f "$binary" ]]; then
        printf 'Supply the path to the Linux OpenCode 2.4.5 executable.\n' >&2
        return 2
    fi
    binary="$(realpath -- "$binary")"
    if command -v cygpath >/dev/null 2>&1; then
        binary="$(cygpath -am "$binary")"
    fi
    build_integration_image
    MSYS_NO_PATHCONV=1 docker run --pull never --rm --log-driver none \
        --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
        --pids-limit 384 --user 1000:1000 \
        --tmpfs /tmp:rw,nosuid,nodev,size=1g \
        --tmpfs /home/tester/qualification:rw,nosuid,nodev,size=128m,uid=1000,gid=1000,mode=0700 \
        --mount "type=bind,source=$binary,target=/usr/local/bin/opencode,readonly" \
        --env HOME=/home/tester/qualification --entrypoint /usr/bin/timeout \
        agent-dlp-test:integration 240 .venvs/runtime/bin/python -m tests.docker.opencode_probe
}

run_native_exec() {
    MSYS_NO_PATHCONV=1 docker run --pull never --rm -i --log-driver none \
        --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
        --pids-limit 384 --user 1000:1000 \
        --tmpfs /tmp:rw,nosuid,nodev,size=512m \
        --tmpfs /home/tester/qualification:rw,nosuid,nodev,size=128m,uid=1000,gid=1000,mode=0700 \
        --env HOME=/home/tester/qualification --entrypoint /usr/bin/timeout \
        agent-dlp-qualification:native-probe 45 /usr/local/bin/python -IB - < tests/docker/native_probe.py
}

run_e2e() {
    local mode="${1:-combined}"
    case "$mode" in
        combined|dlp-only) ;;
        *)
            printf 'Invalid E2E mode: %s (expected combined or dlp-only)\n' "$mode" >&2
            exit 2
            ;;
    esac
    local status=0
    E2E_MODE="$mode" docker compose \
        --file tests/docker/compose.e2e.yml \
        up --build --abort-on-container-exit --exit-code-from synthetic-client || status=$?
    docker compose \
        --file tests/docker/compose.e2e.yml \
        down --volumes --remove-orphans >/dev/null 2>&1 || true
    return "$status"
}

run_prose() {
    if [[ ! -d "$repo_root/model-cache" ]]; then
        printf 'Error: model-cache/ directory not found at %s\n' "$repo_root/model-cache" >&2
        exit 2
    fi
    docker build \
        --file tests/docker/Dockerfile.prose \
        --tag agent-dlp-test:prose \
        .
    docker run --rm \
        --network none \
        --mount "type=bind,source=$repo_root/model-cache,target=/opt/model-cache,readonly" \
        agent-dlp-test:prose
}

cmd="${1:-}"
if [[ -z "$cmd" || "$cmd" == "-h" || "$cmd" == "--help" ]]; then
    usage
    exit 0
fi
shift

require_docker

case "$cmd" in
    unit) run_logged "unit" run_unit "$@" ;;
    clean-install) run_logged "clean-install" run_clean_install "${1:-dlp-only}" ;;
    integration) run_logged "integration" run_integration ;;
    opencode) run_opencode "$@" ;;
    coding-eval) build_coding_eval ;;
    native-exec) run_native_exec ;;
    e2e) run_logged "e2e" run_e2e "${1:-combined}" ;;
    prose) run_logged "prose" run_prose ;;
    all)
        run_logged "clean-install" run_clean_install dlp-only
        run_logged "integration" run_integration
        run_logged "e2e" run_e2e combined
        ;;
    *)
        printf 'Unknown command: %s\n\n' "$cmd" >&2
        usage >&2
        exit 2
        ;;
esac

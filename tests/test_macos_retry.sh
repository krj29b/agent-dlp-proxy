#!/usr/bin/env bash
# Exercise the exact privileged workflow script offline with synthetic GitHub responses.
set -euo pipefail
export GITHUB_REPOSITORY=fixture/repo RUN_ID=42
export expected_error='The job was not acquired by Runner of type hosted even after multiple attempts'

sleep() { [[ $1 == "$((30 * ATTEMPT))" ]]; }
gh() {
    local run='repos/fixture/repo/actions/runs/42'
    case "$*" in
        "api $run/attempts/$ATTEMPT/jobs?per_page=100")
            printf '{"jobs":[{"id":7,"check_run_url":"https://example.invalid/check-runs/8","name":"macOS validation","labels":["macos-latest"],"status":"completed","conclusion":"failure","steps":%s,"runner_id":%s}]}\n' "$steps" "$runner" ;;
        'api repos/fixture/repo/check-runs/8/annotations')
            printf '[{"message":"%s"}]\n' "$message" ;;
        "api $run")
            printf '{"id":42,"event":"pull_request","run_attempt":%s,"status":"completed","conclusion":"%s","head_branch":"topic","head_repository":{"id":1}}\n' "$attempt_now" "$conclusion" ;;
        'api repos/fixture/repo/actions/workflows/ci.yml/runs?event=pull_request&per_page=100')
            printf '{"workflow_runs":[{"id":%s,"run_number":9,"head_branch":"topic","head_repository":{"id":1}}]}\n' "$latest" ;;
        'api --method POST repos/fixture/repo/actions/jobs/7/rerun') echo retry ;;
        *) echo "Unexpected API call: $*" >&2; return 1 ;;
    esac
}
export -f gh sleep

check_retry() {
    local actual
    actual=$(sed -n '/^        run: |$/,$p' .github/workflows/retry-macos.yml |
        sed '1d;s/^          //' | bash -euo pipefail)
    if [[ $actual != "$1" ]]; then
        printf 'Expected "%s", got "%s" for %s\n' "$1" "$actual" "$2" >&2
        exit 1
    fi
}

export ATTEMPT=1 attempt_now=1 conclusion=failure latest=42 steps='[]' runner=0
export message="$expected_error"
check_retry retry initial
ATTEMPT=2 attempt_now=2 check_retry retry second
ATTEMPT=3 attempt_now=3 check_retry '' exhausted
attempt_now=2 check_retry '' manual-rerun
conclusion=cancelled check_retry '' cancelled
latest=43 check_retry '' superseded
runner=123 check_retry '' assigned
steps='[{"conclusion":"failure"}]' check_retry '' test-failure
message='Internal server error' check_retry '' unrelated
echo 'PASS: macOS retry policy'

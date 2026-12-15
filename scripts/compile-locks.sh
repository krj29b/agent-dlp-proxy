#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

mode="${1:-check}"
case "$mode" in
    check|update) ;;
    *) printf 'Usage: %s [check|update]\n' "$0" >&2; exit 2 ;;
esac

scratch="$(mktemp -d)"
trap 'rm -f -- "$scratch/"*.txt; rmdir -- "$scratch"' EXIT

compile() {
    local profile="$1" python="$2"
    shift 2
    local locked="constraints/$profile.txt" candidate="$scratch/$profile.txt"
    # uv reuses the pins in its output file. Normalize Windows checkout line endings.
    tr -d '\r' < "$locked" > "$candidate"
    uv pip compile --quiet --no-config --universal --python-version "$python" \
        --generate-hashes --no-annotate --no-header --only-binary :all: \
        --output-file "$candidate" "$@"
    if [[ "$mode" == update ]]; then
        cp -- "$candidate" "$locked"
    else
        diff -u <(tr -d '\r' < "$locked") "$candidate"
    fi
}

compile dlp 3.12 pyproject.toml
# The meteorjson shim supplies the import. Exclude the vulnerable distribution
# explicitly because --no-config skips uv settings in pyproject.toml.
printf 'orjson\n' > "$scratch/headroom-excludes.txt"
compile headroom 3.11 --group headroom --excludes "$scratch/headroom-excludes.txt"
compile quality 3.12 --group dev

#!/usr/bin/env bash
set -euo pipefail

# Build from committed objects so local policy, CA files and environments stay local.
# Supply a new output directory, and optionally the expected release tag.
output=${1:?Usage: bash scripts/build-release.sh NEW_OUTPUT_DIR [EXPECTED_TAG]}
mkdir -- "$output"
output=$(cd -- "$output" && pwd)
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
commit=$(git rev-parse --verify 'HEAD^{commit}')
version=$(git show "$commit:pyproject.toml" | uv run --no-project --python 3.12 -- python -Ic \
    'import sys, tomllib; print(tomllib.load(sys.stdin.buffer)["project"]["version"])')
component='(0|[1-9][0-9]*)'
if [[ ! $version =~ ^${component}\.${component}\.${component}$ || ${2-v$version} != "v$version" ]]; then
    printf 'Release tag and project version must agree on vMAJOR.MINOR.PATCH.\n' >&2
    exit 1
fi

name="agent-dlp-proxy-$version"
epoch=$(git show -s --format=%ct "$commit")
export SOURCE_DATE_EPOCH="$epoch"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

build() {
    local dir=$1
    mkdir -p -- "$dir/dist"
    git -c core.autocrlf=false -c tar.umask=0022 archive --format=tar --prefix="$name/" "$commit" |
        gzip -n -9 > "$dir/dist/$name.tar.gz"
    tar -xzf "$dir/dist/$name.tar.gz" -C "$dir"
    uv build --offline --no-cache --wheel --python 3.12 --out-dir "$dir/dist" "$dir/$name"
    (cd -- "$dir/dist" && sha256sum -- "$name.tar.gz" "agent_dlp_proxy-${version}-py3-none-any.whl" > SHA256SUMS)
}

build "$scratch/first"
build "$scratch/second"
cmp -- "$scratch/first/dist/SHA256SUMS" "$scratch/second/dist/SHA256SUMS"
cp -- "$scratch/first/dist/"{*.tar.gz,*.whl,SHA256SUMS} "$output/"

# Release versions and verification

The version in `pyproject.toml` is the version printed by `agent-dlp --version`. A stable release tag has the form `vMAJOR.MINOR.PATCH` and must match that version exactly. Published tags and assets are immutable. Corrections get a new version.

## What a version change means

| Change | Version rule |
| --- | --- |
| Fix behavior to match the documented contract, including a detector or dependency security fix | PATCH |
| Add a command, optional flag, optional TOML key with a compatible default, or optional JSON field | MINOR |
| Remove or rename a documented command, flag or TOML key, require a new key, or change a documented default, field type, protection guarantee or exit-code meaning incompatibly | MAJOR from 1.0.0 onward. During 0.x, increment MINOR and describe the migration in the release notes. |

These rules cover `agent-dlp.toml`, `dlp-policy.toml`, operator route packs and machine-readable CLI output. The runtime config accepts schema 1 by default. Route packs require an explicit `schema_version = 1`. Policy files currently use an unversioned schema. Existing valid files must keep their meaning in compatible releases. The [compatibility policy](compatibility-policy.md#deprecation-lifecycle) defines the notice window and warnings that precede a removal.

JSON consumers should check `schema_version` and ignore unfamiliar optional fields. An incompatible change to a versioned input or output requires a new schema version. Dropping support for an existing input schema or changing the default JSON output incompatibly also requires the breaking release increment above.

For the CLI, 0 indicates command success, 1 an operational failure, 2 invalid usage or configuration, 3 a missing runtime, 127 an unavailable agent and 130 an interrupt. A successful `status --json` query reports readiness in its `state` field. Once launched, `agent-dlp run` forwards the agent's exit status. These behaviors form part of the compatibility contract. [Semantic Versioning](https://semver.org/spec/v2.0.0.html)

## Verify a tagged release

Use this procedure for releases built with the provenance workflow. The historical `v0.2.0` qualification record predates it. The source tarball contains the CLI, installer, dependency locks and tests. The wheel contains the importable `agent_dlp` package (including `agent_dlp.dlp`). Each release also includes inventories, license reports and CycloneDX SBOMs for the two Linux runtime profiles.

In Bash, set `TAG` to the desired release tag and `EXPECTED_COMMIT` to the full commit SHA from the reviewed release revision. Use an empty directory with Git, tar and a recent authenticated GitHub CLI. The checksum step uses `sha256sum` on Linux and Git Bash, or `shasum` on macOS. Fetching the tag and peeling it to a commit works with both annotated and lightweight tags. For a maintainer-signed annotated tag, also run `git --git-dir=source.git verify-tag "$TAG"` with the maintainer's trusted public key.

```bash
set -euo pipefail
: "${TAG:?Set the release tag}" "${EXPECTED_COMMIT:?Set the reviewed commit SHA}"
repo=krj29b/agent-dlp-proxy
git init --bare -q source.git
git --git-dir=source.git fetch --quiet --depth=1 "https://github.com/$repo.git" \
  "refs/tags/$TAG:refs/tags/$TAG"
test "$(git --git-dir=source.git rev-parse "refs/tags/$TAG^{commit}")" = "$EXPECTED_COMMIT"
gh release download "$TAG" --repo "$repo" --dir assets
cd assets
policy=(--repo "$repo" --signer-workflow "$repo/.github/workflows/ci.yml"
        --source-ref "refs/tags/$TAG" --source-digest "$EXPECTED_COMMIT"
        --deny-self-hosted-runners)
gh attestation verify SHA256SUMS "${policy[@]}"
if [[ "$OSTYPE" == darwin* ]]; then shasum -a 256 -c SHA256SUMS; else sha256sum --check SHA256SUMS; fi
```

The first check authenticates the manifest against the repository, workflow, tag and reviewed commit. The checksum check then covers every listed file. You can also pass an individual asset to the same `gh attestation verify` command.

For offline verification, obtain the trusted roots on a trusted connected machine with `gh attestation trusted-root > trusted_root.jsonl`. Transfer those roots, the release assets, and the independently checked tag and commit to the offline machine. With the same `policy` array, verify the bundled signature before using the manifest. [GitHub CLI verification options](https://cli.github.com/manual/gh_attestation_verify)

```bash
gh attestation verify SHA256SUMS "${policy[@]}" \
  --bundle provenance.sigstore.json --custom-trusted-root /trusted/path/trusted_root.jsonl
if [[ "$OSTYPE" == darwin* ]]; then shasum -a 256 -c SHA256SUMS; else sha256sum --check SHA256SUMS; fi
```

After both checks pass, extract the source archive into a writable directory and run the installer. Dependency installation uses the hashes in the archive's lockfiles.

```bash
tar -xzf "agent-dlp-proxy-${TAG#v}.tar.gz"
cd "agent-dlp-proxy-${TAG#v}"
```

Follow the [two-command first run](../guides/getting-started.md#installation-from-scratch) in that directory. The wheel alone cannot provision the managed proxy or run its local protocol probe.

## Reproduce the build

On Linux with Git, GNU tar, gzip, sha256sum, Python 3.12 and uv 0.13.5, check out the verified commit and run the following from the repository root. Supply a new directory for the output.

```bash
bash scripts/build-release.sh ../rebuilt "$TAG"
(cd ../rebuilt && sha256sum --check /path/to/verified/assets/SHA256SUMS --ignore-missing)
```

The script archives the commit twice, builds the wheel offline from each extraction with the pinned uv backend, and compares the SHA-256 digests. The release-build CI job runs the combined-mode installation and lifecycle test from the tarball and loads the installed wheel in isolated Python. On a matching tag, CI waits for qualification and dependency audits, signs the assets and stages them in a draft GitHub Release for maintainer publication. [Release workflow](../../.github/workflows/ci.yml)

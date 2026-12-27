"""Restrict the Windows interception CA before the proxy opens it.

Applies a protected discretionary ACL granting full access only to the current
user account and SYSTEM, and rejects reparse points or hard-linked key files.
"""

from collections.abc import Mapping
from contextlib import suppress
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

from agent_dlp.config import LOOPBACK, ConfigError, RuntimeConfig

MAX_EXTRA_CA_BYTES = 4 * 1024 * 1024
CA_ENV_VARS = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "CODEX_CA_CERTIFICATE")


_RESTRICT_CA = """
$ErrorActionPreference = 'Stop'
$directory = $env:AGENT_DLP_CA_PATH
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Set-PrivateAcl($path, $flags) {
    if ($flags) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
    } else {
        $acl = [Security.AccessControl.FileSecurity]::new()
    }
    $acl.SetSecurityDescriptorSddlForm(
        "D:P(A;${flags};FA;;;${sid})(A;${flags};FA;;;SY)",
        [Security.AccessControl.AccessControlSections]::Access)
    if ($flags) {
        [IO.Directory]::SetAccessControl($path, $acl)
    } else {
        [IO.File]::SetAccessControl($path, $acl)
    }
}
Set-PrivateAcl $directory 'OICI'
foreach ($name in @('mitmproxy-ca.pem', 'mitmproxy-ca.p12')) {
    $path = Join-Path $directory $name
    if (Test-Path -LiteralPath $path) { Set-PrivateAcl $path '' }
}
"""


def protect_ca_directory(directory: Path) -> None:
    """Restrict ACLs on the interception CA directory and private key files on Windows.

    No-ops on non-Windows platforms. Validates that the directory and existing
    key files are not reparse points or hard-linked before invoking PowerShell
    to replace their ACLs.
    """
    if os.name != "nt":
        return
    directory.mkdir(parents=True, exist_ok=True)
    for path in (directory, directory / "mitmproxy-ca.pem", directory / "mitmproxy-ca.p12"):
        try:
            attributes = path.lstat()
        except FileNotFoundError:
            continue
        if attributes.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise RuntimeError("The interception CA directory and keys must not be reparse points.")
        if path != directory and (not stat.S_ISREG(attributes.st_mode) or attributes.st_nlink != 1):
            raise RuntimeError("The interception CA keys must be regular files without hard links.")
    powershell = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run(  # noqa: S603
        [str(powershell), "-NoProfile", "-NonInteractive", "-Command", _RESTRICT_CA],
        env={**os.environ, "AGENT_DLP_CA_PATH": str(directory.absolute())},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
        timeout=30,
        check=False,
    )
    if result.returncode:
        raise RuntimeError("Could not restrict the interception CA directory. Use a dedicated directory owned by this account.")


def merge_no_proxy(existing: str | None) -> str:
    """Preserve user ``NO_PROXY`` entries while guaranteeing ``localhost`` and ``127.0.0.1`` bypass."""
    ordered: list[str] = ["localhost", LOOPBACK]
    seen = {item.lower() for item in ordered}
    if existing:
        for raw in existing.split(","):
            entry = raw.strip()
            if entry and entry.lower() not in seen:
                seen.add(entry.lower())
                ordered.append(entry)
    return ",".join(ordered)


def _is_generated_bundle(resolved: Path, config: RuntimeConfig) -> bool:
    """Return True if ``resolved`` is one of Agent DLP's own CA or certifi bundle files."""
    if resolved == config.ca_bundle.resolve() or resolved == (config.ca_dir / "mitmproxy-ca-cert.pem").resolve():
        return True
    if resolved.parent == config.state_dir.resolve() and (
        resolved.name == "upstream-ca-bundle.pem"
        or (resolved.name.startswith("ca-bundle-") and resolved.suffix == ".pem")
    ):
        return True
    with suppress(Exception):
        import certifi

        if resolved == Path(certifi.where()).resolve():
            return True
    return False


def _read_ca_pem(path: Path, *, strict: bool) -> bytes:
    """Read one regular PEM certificate bundle, rejecting private keys and oversize files."""
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_EXTRA_CA_BYTES:
            raise ValueError("must be a regular PEM file within the size limit")
        raw = path.read_bytes()
    except (OSError, ValueError):
        if strict:
            raise ConfigError("paths.extra_ca_bundle must be a readable PEM certificate file.") from None
        return b""
    if b"PRIVATE KEY" in raw or b"-----BEGIN CERTIFICATE-----" not in raw:
        if strict:
            raise ConfigError("paths.extra_ca_bundle must contain PEM certificates and no private keys.")
        print(f"agent-dlp: skipped unusable CA bundle {path.name}", file=sys.stderr)
        return b""
    return raw.strip()


def collect_extra_ca_pem(
    config: RuntimeConfig, env: Mapping[str, str], *, strict_config: bool = True,
) -> bytes:
    """Collect deduplicated user/corporate PEM certificates from config and caller environment."""
    candidates: list[tuple[Path, bool]] = []
    if config.extra_ca_bundle is not None:
        candidates.append((config.extra_ca_bundle, strict_config))
    for var in CA_ENV_VARS:
        raw = env.get(var, "").strip()
        if raw:
            candidates.append((Path(raw).expanduser(), False))
    seen: set[Path] = set()
    chunks: list[bytes] = []
    for path, strict in candidates:
        try:
            resolved = path.resolve()
        except OSError:
            if strict:
                raise ConfigError("paths.extra_ca_bundle is not a usable local file path.") from None
            continue
        if resolved in seen or _is_generated_bundle(resolved, config):
            continue
        seen.add(resolved)
        pem = _read_ca_pem(resolved, strict=strict)
        if pem:
            chunks.append(pem)
    return b"\n".join(chunks)


def write_merged_ca_bundle(base_bundle: Path, extra_pem: bytes, state_dir: Path) -> Path:
    """Return a merged CA bundle path containing ``base_bundle`` plus ``extra_pem``."""
    if not extra_pem or not base_bundle.is_file():
        return base_bundle
    base_bytes = base_bundle.read_bytes()
    if extra_pem in base_bytes:
        return base_bundle
    combined = base_bytes.rstrip() + b"\n" + extra_pem + b"\n"
    digest = hashlib.sha256(combined).hexdigest()[:12]
    state_dir.mkdir(parents=True, exist_ok=True)
    target = state_dir / f"ca-bundle-{digest}.pem"
    if not target.is_file() or target.read_bytes() != combined:
        target.write_bytes(combined)
    return target

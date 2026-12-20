"""Restrict the Windows interception CA before the proxy opens it.

Applies a protected discretionary ACL granting full access only to the current
user account and SYSTEM, and rejects reparse points or hard-linked key files.
"""

import os
from pathlib import Path
import stat
import subprocess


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

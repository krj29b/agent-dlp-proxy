# Runs on the disposable Windows clean-install VM after the real CA is generated.
$ErrorActionPreference = 'Stop'
$outcome = 'unverified'
$account = $null
try {
    $key = (Resolve-Path '.build/p1-install/ca/mitmproxy-ca.pem').Path
    $ownerHandle = [IO.File]::OpenRead($key)
    $ownerHandle.Dispose()
    $pkcs12 = [IO.Path]::ChangeExtension($key, '.p12')
    $ownerHandle = [IO.File]::OpenRead($pkcs12)
    $ownerHandle.Dispose()

    $name = 'dlptest' + [guid]::NewGuid().ToString('N').Substring(0, 10)
    $password = ConvertTo-SecureString ('aA1!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $account = New-LocalUser -Name $name -Password $password
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if ($account.SID.Value -notin (Get-LocalGroupMember $users.Name).SID.Value) {
        Add-LocalGroupMember -Group $users.Name -Member $account
    }

    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.ComponentModel;
using System.Security;
using System.Security.Principal;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class CaAccessCheck {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LogonUser(string user, string domain, IntPtr password,
        int type, int provider, out SafeAccessTokenHandle token);

    public static string Verify(string user, SecureString password, string expectedSid, string[] keys) {
        IntPtr secret = Marshal.SecureStringToGlobalAllocUnicode(password);
        try {
            SafeAccessTokenHandle token;
            if (!LogonUser(user, ".", secret, 2, 0, out token))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            using (token) {
                return WindowsIdentity.RunImpersonated(token, () => {
                    using (var identity = WindowsIdentity.GetCurrent()) {
                        if (identity.User.Value != expectedSid ||
                            new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                            return "unverified";
                    }
                    using (File.OpenRead(Path.Combine(Environment.SystemDirectory, "cmd.exe"))) {}
                    foreach (string key in keys) {
                        try {
                            using (File.OpenRead(key)) {}
                            return "fail";
                        } catch (UnauthorizedAccessException) {
                            continue;
                        }
                    }
                    return "pass";
                });
            }
        } finally {
            Marshal.ZeroFreeGlobalAllocUnicode(secret);
        }
    }
}
'@
    $outcome = [CaAccessCheck]::Verify($name, $password, $account.SID.Value, @($key, $pkcs12))
} finally {
    $report = [ordered]@{
        finding = 'DLP-15'
        check = 'windows-second-user-ca-key-read'
        outcome = $outcome
        commit = $env:GITHUB_SHA
        image = $env:ImageVersion
        run_attempt = $env:GITHUB_RUN_ATTEMPT
    }
    $report | ConvertTo-Json | Set-Content "$env:RUNNER_TEMP/dlp15-windows.json" -Encoding utf8
    "DLP-15 Windows second-user CA key access check - **$outcome**" >> $env:GITHUB_STEP_SUMMARY
    if ($account) { Remove-LocalUser -SID $account.SID }
}
if ($outcome -ne 'pass') { throw "Windows second-user CA key access check: $outcome" }

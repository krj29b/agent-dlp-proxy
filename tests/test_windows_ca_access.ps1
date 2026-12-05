# Runs on the disposable Windows clean-install VM after the real CA is generated.
$ErrorActionPreference = 'Stop'
$outcome = 'unverified'
$configured = 'unverified'
$migration = 'unverified'
$default = 'unverified'
$trust = 'unverified'
$account = $null
$runtime = (Resolve-Path '.venvs/runtime/Scripts/python.exe').Path
$stores = 'Cert:\CurrentUser\Root', 'Cert:\CurrentUser\CA', 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\CA'
function Get-TrustSnapshot {
    foreach ($store in $stores) {
        Get-ChildItem -LiteralPath $store | Sort-Object Thumbprint | ForEach-Object { "$store/$($_.Thumbprint)" }
    }
}
function Invoke-Stack([string] $operation, [string] $config = 'agent-dlp.toml') {
    & $runtime -m agent_dlp --config-file $config $operation | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Stack operation failed: $operation" }
}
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
    $keys = @($key, $pkcs12)
    $configured = [CaAccessCheck]::Verify($name, $password, $account.SID.Value, $keys)
    $before = Get-TrustSnapshot

    # Give a test account explicit read permissions on synthetic fixture keys,
    # then verify startup removes them without regenerating the CA.
    $hashes = @(Get-FileHash -LiteralPath $keys).Hash
    foreach ($file in $keys) {
        & icacls.exe $file /grant "*$($account.SID.Value):R" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not seed the existing-key ACL fixture' }
    }
    try {
        if ([CaAccessCheck]::Verify($name, $password, $account.SID.Value, $keys) -ne 'fail') {
            throw 'The existing-key ACL fixture did not grant read access'
        }
        Invoke-Stack restart
        $migration = [CaAccessCheck]::Verify($name, $password, $account.SID.Value, $keys)
        if (Compare-Object $hashes @(Get-FileHash -LiteralPath $keys).Hash) { $migration = 'fail' }
    } finally {
        Invoke-Stack stop
        foreach ($file in $keys) {
            & icacls.exe $file /remove:g "*$($account.SID.Value)" | Out-Null
        }
    }

    $defaultDir = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.mitmproxy'
    if (Test-Path -LiteralPath $defaultDir) { throw 'The default CA test requires a fresh runner profile' }
    $config = '.build/p1-install/default-ca.toml'
    Get-Content agent-dlp.toml | Where-Object { $_ -notmatch '^ca_dir\s*=' } | Set-Content $config
    try {
        Invoke-Stack start $config
        $defaultKeys = @((Join-Path $defaultDir 'mitmproxy-ca.pem'), (Join-Path $defaultDir 'mitmproxy-ca.p12'))
        foreach ($file in $defaultKeys) { [IO.File]::OpenRead($file).Dispose() }
        $default = [CaAccessCheck]::Verify($name, $password, $account.SID.Value, $defaultKeys)

        $bin = New-Item -ItemType Directory '.build/p1-install/trust-agent'
        $modules = New-Item -ItemType Directory (Join-Path $bin.FullName 'node_modules')
        'node "%~dp0\node_modules\trust-check.js" %*' | Set-Content (Join-Path $bin.FullName 'codex.cmd')
        @'
const fs = require('node:fs');
const assert = require('node:assert/strict');
const { X509Certificate } = require('node:crypto');
const bundle = process.env.CODEX_CA_CERTIFICATE;
assert.ok(bundle);
for (const name of ['SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE', 'NODE_EXTRA_CA_CERTS']) {
    assert.equal(process.env[name], bundle);
}
const text = fs.readFileSync(bundle, 'utf8');
const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
assert.ok(blocks.length > 1);
const remaining = text.replace(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g, '');
assert.ok(remaining.split(/\r?\n/).every(line => /^\s*(?:#.*)?$/.test(line)),
    'Unexpected content outside public certificates');
assert.ok(!text.includes('PRIVATE KEY-----'), 'Private key label in client bundle');
const local = new X509Certificate(fs.readFileSync(process.argv[2]));
assert.equal(blocks.filter(pem => new X509Certificate(pem).fingerprint256 === local.fingerprint256).length, 1);
'@ | Set-Content (Join-Path $modules.FullName 'trust-check.js')
        $previousPath = $env:PATH
        try {
            $env:PATH = "$($bin.FullName);$previousPath"
            & $runtime -m agent_dlp --config-file $config run codex -- (Join-Path $defaultDir 'mitmproxy-ca-cert.pem')
            $trust = if ($LASTEXITCODE -eq 0) { 'pass' } else { 'fail' }
        } finally {
            $env:PATH = $previousPath
        }
    } finally {
        Invoke-Stack stop $config
    }
    if (Compare-Object $before (Get-TrustSnapshot)) { $trust = 'fail' }
    $outcome = if ('unverified' -in ($configured, $migration, $default, $trust)) { 'unverified' }
        elseif ('fail' -in ($configured, $migration, $default, $trust)) { 'fail' } else { 'pass' }
} finally {
    $report = [ordered]@{
        finding = 'DLP-15'
        check = 'windows-second-user-ca-key-read'
        outcome = $outcome
        checkout_relative = $configured
        existing_keys_after_restart = $migration
        default = $default
        agent_trust = $trust
        commit = $env:GITHUB_SHA
        image = $env:ImageVersion
        run_attempt = $env:GITHUB_RUN_ATTEMPT
    }
    $report | ConvertTo-Json | Set-Content "$env:RUNNER_TEMP/dlp15-windows.json" -Encoding utf8
    "DLP-15 Windows - checkout-relative **$configured**, existing keys **$migration**, default **$default**, agent trust **$trust**" >> $env:GITHUB_STEP_SUMMARY
    if ($account) { Remove-LocalUser -SID $account.SID }
}
if ($outcome -ne 'pass') { throw "Windows second-user CA key access check: $outcome" }

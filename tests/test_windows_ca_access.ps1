# Runs on the disposable Windows clean-install VM after the real CA is generated.
$ErrorActionPreference = 'Stop'
$outcome = 'unverified'
$account = $null
$task = $null
try {
    $key = (Resolve-Path '.build/p1-install/ca/mitmproxy-ca.pem').Path
    $ownerHandle = [IO.File]::OpenRead($key)
    $ownerHandle.Dispose()

    $name = 'dlptest' + [guid]::NewGuid().ToString('N').Substring(0, 10)
    $password = ConvertTo-SecureString ('aA1!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $account = New-LocalUser -Name $name -Password $password
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if ($account.SID.Value -notin (Get-LocalGroupMember $users.Name).SID.Value) {
        Add-LocalGroupMember -Group $users.Name -Member $account
    }

    $probe = @'
$ErrorActionPreference = 'Stop'
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($identity.User.Value -ne 'EXPECTED_SID' -or
        $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 3 }
    $control = [IO.File]::OpenRead("$env:SystemRoot\System32\cmd.exe")
    $control.Dispose()
    try {
        $handle = [IO.File]::OpenRead('KEY_PATH')
        $handle.Dispose()
        exit 2
    } catch [UnauthorizedAccessException] {
        exit 41
    }
} catch { exit 3 }
'@
    $probe = $probe.Replace('EXPECTED_SID', $account.SID.Value).Replace('KEY_PATH', $key.Replace("'", "''"))
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -Argument "-NoProfile -NonInteractive -EncodedCommand $encoded" -WorkingDirectory $env:SystemRoot
    $principal = New-ScheduledTaskPrincipal -UserId $account.SID.Value -LogonType S4U -RunLevel Limited
    $task = Register-ScheduledTask -TaskName $name -Action $action -Principal $principal
    # A distinct success code also distinguishes completion from an unstarted task.
    Start-ScheduledTask -InputObject $task
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    do {
        Start-Sleep -Milliseconds 250
        $result = Get-ScheduledTaskInfo -TaskName $name
        $state = (Get-ScheduledTask -TaskName $name).State
    } while (($state -ne 'Ready' -or $result.LastRunTime.Year -lt 2000) -and [DateTime]::UtcNow -lt $deadline)
    if ($state -ne 'Ready') { throw 'Windows access probe timed out' }
    switch ($result.LastTaskResult) {
        41 { $outcome = 'pass' }
        2 { $outcome = 'fail' }
    }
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
    if ($task) { Unregister-ScheduledTask -TaskName $name -Confirm:$false }
    if ($account) { Remove-LocalUser -SID $account.SID }
}
if ($outcome -ne 'pass') { throw "Windows second-user CA key access check: $outcome" }

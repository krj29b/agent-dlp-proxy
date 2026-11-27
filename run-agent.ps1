param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('codex', 'claude', 'agy')]
    [string]$Agent,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$AgentArgs
)

$ErrorActionPreference = 'Stop'
$stackDir = $PSScriptRoot
$python = Join-Path $stackDir '.venv\Scripts\python.exe'
$stackPy = Join-Path $stackDir 'stack.py'
$bundle = Join-Path $stackDir 'ca-bundle.pem'

$cmd = Get-Command "$Agent.cmd" -ErrorAction SilentlyContinue
if (-not $cmd) { $cmd = Get-Command "$Agent.exe" -ErrorAction SilentlyContinue }
if (-not $cmd) { $cmd = Get-Command $Agent -ErrorAction SilentlyContinue }
if (-not $cmd) {
    [Console]::Error.WriteLine("Agent `"$Agent`" was not found in PATH.")
    exit 127
}

& $python $stackPy ensure
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if (-not (Test-Path -LiteralPath $bundle)) {
    [Console]::Error.WriteLine("Missing CA bundle: $bundle")
    exit 1
}

$settings = @{
    HTTP_PROXY = 'http://127.0.0.1:8080'
    HTTPS_PROXY = 'http://127.0.0.1:8080'
    NO_PROXY = 'localhost,127.0.0.1'
    NODE_EXTRA_CA_CERTS = $bundle
    SSL_CERT_FILE = $bundle
    REQUESTS_CA_BUNDLE = $bundle
}
$previous = @{}
$exitCode = 0
try {
    foreach ($name in $settings.Keys) {
        $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        [Environment]::SetEnvironmentVariable($name, $settings[$name], 'Process')
    }
    & $cmd.Source @AgentArgs
    $exitCode = if ($null -ne $LASTEXITCODE) { $LASTEXITCODE } else { 0 }
}
finally {
    foreach ($name in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
    }
}

[Console]::Error.WriteLine('')
$statsOutput = & $python $stackPy stats 2>&1
foreach ($line in $statsOutput) {
    [Console]::Error.WriteLine($line)
}
exit $exitCode

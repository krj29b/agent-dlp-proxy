$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$stackPy = Join-Path $PSScriptRoot 'stack.py'
if (-not $args.Count) { throw 'Usage: .\safe-ai.ps1 <codex|claude> [args...]' }
if ($args[0] -notin @('codex', 'claude')) {
    throw "Unsupported agent: $($args[0]) (expected: codex, claude)"
}
$launchJson = & $python $stackPy agent-env --agent-env json
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$launch = $launchJson | ConvertFrom-Json
$bundle = $launch.bundle
if (-not $launch.proxy -or -not $bundle -or -not (Test-Path -LiteralPath $bundle)) {
    throw 'Could not read proxy settings or CA bundle. Start the stack first (stack.py start).'
}

$settings = @{
    HTTP_PROXY = $launch.proxy
    HTTPS_PROXY = $launch.proxy
    NO_PROXY = 'localhost,127.0.0.1'
    NODE_EXTRA_CA_CERTS = $bundle
    SSL_CERT_FILE = $bundle
    REQUESTS_CA_BUNDLE = $bundle
}
$previous = @{}
try {
    foreach ($name in $settings.Keys) {
        $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        [Environment]::SetEnvironmentVariable($name, $settings[$name], 'Process')
    }
    $agent = $args[0]
    $agentArgs = @($args | Select-Object -Skip 1)
    & $agent @agentArgs
}
finally {
    foreach ($name in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
    }
}

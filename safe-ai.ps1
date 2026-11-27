$bundle = Join-Path $PSScriptRoot 'ca-bundle.pem'
if (-not $args.Count) { throw 'Użycie: .\safe-ai.ps1 codex [argumenty]' }
if (-not (Test-Path -LiteralPath $bundle)) { throw 'Brak pakietu CA. Uruchom stos.' }

$settings = @{
    HTTP_PROXY = 'http://127.0.0.1:8080'
    HTTPS_PROXY = 'http://127.0.0.1:8080'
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

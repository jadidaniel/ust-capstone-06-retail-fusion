# Build and start the hardened production stack (Windows PowerShell 5.1+).
#   $env:ANTHROPIC_API_KEY = '<key>'      # first run only; stored in the gitignored .env.prod
#   .\deploy\run_prod.ps1
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)

function New-Secret { $b = New-Object byte[] 32; (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($b); ($b | ForEach-Object { $_.ToString('x2') }) -join '' }

if (-not (Test-Path .env.prod)) {
    if (-not $env:ANTHROPIC_API_KEY) { throw 'Set $env:ANTHROPIC_API_KEY first (only needed to create .env.prod).' }
    @(
        "ANTHROPIC_API_KEY=$($env:ANTHROPIC_API_KEY)",
        'LLM_PROXY_BASE_URL=https://llmproxy.ustrnd.com',
        'PRIMARY_MODEL=claude-sonnet-5-gama',
        'ESCALATION_MODEL=claude-sonnet-5-gama',
        'OIDC_ISSUER=https://auth.ust-capstone.internal',
        "OIDC_HS256_SECRET=$(New-Secret)",
        "OBO_SECRET=$(New-Secret)",
        'GUARDRAILS_MODE=FULL_PRODUCTION'
    ) | Set-Content -Path .env.prod -Encoding ascii
    Write-Host 'Created .env.prod (gitignored).'
}

if (-not (Test-Path deploy\certs\tls.crt)) { throw 'Missing deploy\certs\tls.crt / tls.key (self-signed is fine for a local run).' }

docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build
if ($LASTEXITCODE -ne 0) { throw 'docker compose failed' }

Write-Host 'Waiting for https://localhost/healthz ...'
for ($i = 0; $i -lt 40; $i++) {
    $out = curl.exe -fsSk https://localhost/healthz 2>$null
    if ($LASTEXITCODE -eq 0) { Write-Host $out; break }
    Start-Sleep -Seconds 3
}
docker compose -f docker-compose.prod.yml --env-file .env.prod ps
Write-Host 'App: https://localhost/  (self-signed cert: accept the browser warning)'

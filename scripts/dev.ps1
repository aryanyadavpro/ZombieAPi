# Windows PowerShell 5.1 helper script for Zombie API Discovery & Defence Platform
param(
    [Parameter(Position = 0)]
    [ValidateSet("secrets", "verify-backend", "verify-frontend", "up-demo", "down", "verify-audit")]
    [string]$Task = "verify-backend"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

switch ($Task) {
    "secrets" {
        python -c "import secrets, base64; print('JWT_SIGNING_SECRET=' + secrets.token_hex(32)); print('TELEMETRY_INGEST_TOKEN=' + secrets.token_hex(32)); print('TELEMETRY_HMAC_SALT_SECRET=' + secrets.token_hex(32)); print('WEBHOOK_ENCRYPTION_KEY=' + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
    }
    "verify-backend" {
        Set-Location "$Root\backend"
        & .\.venv\Scripts\ruff.exe check app tests
        & .\.venv\Scripts\ruff.exe format --check app tests
        & .\.venv\Scripts\mypy.exe app
        & .\.venv\Scripts\bandit.exe -r app -ll
        & .\.venv\Scripts\pytest.exe -q
    }
    "verify-frontend" {
        Set-Location "$Root\frontend"
        npm run lint
        npm run typecheck
        npm run build
    }
    "up-demo" {
        Set-Location $Root
        docker compose -f docker-compose.yml -f docker-compose.dev.yml -f docker-compose.demo.yml --profile demo up -d --build
    }
    "down" {
        Set-Location $Root
        docker compose -f docker-compose.yml -f docker-compose.dev.yml -f docker-compose.demo.yml --profile demo down
    }
    "verify-audit" {
        Set-Location $Root
        docker compose exec inspection-engine python /app/scripts/verify-audit-chain.py
    }
}

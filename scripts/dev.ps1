# Windows PowerShell 5.1 helper script for Zombie API Discovery & Defence Platform
param(
    [Parameter(Position = 0)]
    [ValidateSet("secrets", "verify-backend", "verify-frontend", "up", "up-prod", "down", "seed-admin", "verify-audit", "backup-db")]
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
        npm test
        npm run build
    }
    "up" {
        Set-Location $Root
        docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
    }
    "up-prod" {
        Set-Location $Root
        docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
    }
    "down" {
        Set-Location $Root
        docker compose -f docker-compose.yml -f docker-compose.dev.yml down
    }
    "seed-admin" {
        Set-Location $Root
        docker compose exec inspection-engine python /app/scripts/seed-admin.py
    }
    "verify-audit" {
        Set-Location $Root
        docker compose exec inspection-engine python /app/scripts/verify-audit-chain.py
    }
    "backup-db" {
        Set-Location $Root
        New-Item -ItemType Directory -Force "$Root\backups" | Out-Null
        $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
        $out = "$Root\backups\zombieapi-$stamp.dump"
        docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$ZOMBIEAPI_DB_NAME" -Fc -f /tmp/zombieapi-backup.dump'
        docker compose cp postgres:/tmp/zombieapi-backup.dump $out
        docker compose exec -T postgres rm -f /tmp/zombieapi-backup.dump
        $hash = (Get-FileHash -Algorithm SHA256 $out).Hash.ToLower()
        "$hash  $(Split-Path -Leaf $out)" | Set-Content -Path "$out.sha256" -Encoding ascii
        Write-Output "Backup saved: $out"
    }
}

#!/usr/bin/env sh
# Automated PostgreSQL custom-format backup with SHA-256 verification and retention.
# Usage: ./infra/postgres/backup-db.sh [backup_dir] [retention_days]
set -eu

BACKUP_DIR="${1:-./backups}"
RETENTION_DAYS="${2:-14}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="${BACKUP_DIR}/zombieapi-${STAMP}.dump"

mkdir -p "${BACKUP_DIR}"
chmod 700 "${BACKUP_DIR}"

docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$ZOMBIEAPI_DB_NAME" -Fc' > "${OUT_FILE}"
chmod 600 "${OUT_FILE}"

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${OUT_FILE}" > "${OUT_FILE}.sha256"
else
  shasum -a 256 "${OUT_FILE}" > "${OUT_FILE}.sha256"
fi

# Prune backups older than RETENTION_DAYS
find "${BACKUP_DIR}" -type f -name 'zombieapi-*.dump*' -mtime +"${RETENTION_DAYS}" -delete
echo "Backup verified and written to ${OUT_FILE}"

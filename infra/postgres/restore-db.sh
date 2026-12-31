#!/usr/bin/env sh
# Verified PostgreSQL restore script (requires explicit confirmation).
# Usage: ./infra/postgres/restore-db.sh ./backups/zombieapi-YYYYMMDDTHHMMSSZ.dump
set -eu

DUMP_FILE="${1:-}"
if [ -z "${DUMP_FILE}" ] || [ ! -f "${DUMP_FILE}" ]; then
  echo "Usage: $0 <path-to-dump-file>" >&2
  exit 1
fi

if [ -f "${DUMP_FILE}.sha256" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "${DUMP_FILE}.sha256"
  else
    shasum -a 256 -c "${DUMP_FILE}.sha256"
  fi
fi

echo "WARNING: Restoring ${DUMP_FILE} will overwrite objects in the target database."
printf "Type RESTORE to continue: "
read -r CONFIRM
if [ "${CONFIRM}" != "RESTORE" ]; then
  echo "Aborted."
  exit 1
fi

docker compose exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d "$ZOMBIEAPI_DB_NAME" --clean --if-exists --no-owner --exit-on-error' < "${DUMP_FILE}"
echo "Restore completed from ${DUMP_FILE}"

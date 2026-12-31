#!/usr/bin/env bash
# =============================================================================
# PostgreSQL Initialization Script (/docker-entrypoint-initdb.d/)
# Creates two isolated logical databases with least-privilege roles:
#   1. kong       -> owned strictly by kong_user
#   2. zombieapi  -> DDL owned by zombieapi_migrator; runtime DML by zombieapi_app
# All passwords are injected via environment variables (never hardcoded).
# =============================================================================
set -euo pipefail

: "${KONG_DB_NAME:?KONG_DB_NAME is required}"
: "${KONG_DB_USER:?KONG_DB_USER is required}"
: "${KONG_DB_PASSWORD:?KONG_DB_PASSWORD is required}"
: "${ZOMBIEAPI_DB_NAME:?ZOMBIEAPI_DB_NAME is required}"
: "${ZOMBIEAPI_MIGRATOR_USER:?ZOMBIEAPI_MIGRATOR_USER is required}"
: "${ZOMBIEAPI_MIGRATOR_PASSWORD:?ZOMBIEAPI_MIGRATOR_PASSWORD is required}"
: "${ZOMBIEAPI_APP_USER:?ZOMBIEAPI_APP_USER is required}"
: "${ZOMBIEAPI_APP_PASSWORD:?ZOMBIEAPI_APP_PASSWORD is required}"

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname postgres \
  -v kong_db="${KONG_DB_NAME}" \
  -v kong_user="${KONG_DB_USER}" \
  -v kong_pw="${KONG_DB_PASSWORD}" \
  -v app_db="${ZOMBIEAPI_DB_NAME}" \
  -v mig_user="${ZOMBIEAPI_MIGRATOR_USER}" \
  -v mig_pw="${ZOMBIEAPI_MIGRATOR_PASSWORD}" \
  -v app_user="${ZOMBIEAPI_APP_USER}" \
  -v app_pw="${ZOMBIEAPI_APP_PASSWORD}" <<'EOSQL'
-- 1. Roles
CREATE ROLE :"kong_user" LOGIN PASSWORD :'kong_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE :"mig_user" LOGIN PASSWORD :'mig_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE :"app_user" LOGIN PASSWORD :'app_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;

-- 2. Isolated Kong database
CREATE DATABASE :"kong_db" OWNER :"kong_user";
REVOKE ALL ON DATABASE :"kong_db" FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE :"kong_db" TO :"kong_user";

-- 3. Isolated ZombieAPI database
CREATE DATABASE :"app_db" OWNER :"mig_user";
REVOKE ALL ON DATABASE :"app_db" FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE :"app_db" TO :"mig_user";
GRANT CONNECT ON DATABASE :"app_db" TO :"app_user";
EOSQL

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname "${ZOMBIEAPI_DB_NAME}" \
  -v mig_user="${ZOMBIEAPI_MIGRATOR_USER}" \
  -v app_user="${ZOMBIEAPI_APP_USER}" <<'EOSQL'
CREATE EXTENSION IF NOT EXISTS pgcrypto;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT ALL ON SCHEMA public TO :"mig_user";
GRANT USAGE ON SCHEMA public TO :"app_user";

-- Default privileges for tables/sequences created by zombieapi_migrator.
-- Note: audit_logs explicitly revokes UPDATE/DELETE/TRUNCATE in Alembic migration.
ALTER DEFAULT PRIVILEGES FOR ROLE :"mig_user" IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app_user";
ALTER DEFAULT PRIVILEGES FOR ROLE :"mig_user" IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO :"app_user";
EOSQL

echo "Initialized isolated databases '${KONG_DB_NAME}' and '${ZOMBIEAPI_DB_NAME}' with least-privilege roles."

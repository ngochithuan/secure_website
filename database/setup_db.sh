#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Creates the database roles, the database, the schema, seed data and grants.
#
# Usage:   ./database/setup_db.sh            (uses DB_NAME from .env)
#          ./database/setup_db.sh mydb_test  (override database name)
#
# Reads credentials from the project-root .env file (never committed).
# Requires a PostgreSQL superuser for the role/database creation step
# (PG_SUPERUSER, default "postgres").
# ---------------------------------------------------------------------------
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"

if [[ -f "$ROOT/.env" ]]; then
  set -a; # shellcheck disable=SC1091
  source "$ROOT/.env"; set +a
fi

: "${DB_HOST:=127.0.0.1}"
: "${DB_PORT:=5432}"
: "${DB_NAME:=unirecords}"
: "${DB_OWNER_USER:=uni_owner}"
: "${DB_APP_USER:=uni_app}"
: "${PG_SUPERUSER:=postgres}"
: "${DB_OWNER_PASSWORD:?DB_OWNER_PASSWORD must be set in .env}"
: "${DB_APP_PASSWORD:?DB_APP_PASSWORD must be set in .env}"

TARGET_DB="${1:-$DB_NAME}"
PSQL=(psql -X -q -v ON_ERROR_STOP=1 -h "$DB_HOST" -p "$DB_PORT")

echo "==> [superuser] roles and database '$TARGET_DB'"
"${PSQL[@]}" -U "$PG_SUPERUSER" -d postgres \
  -v owner="$DB_OWNER_USER" -v owner_pw="$DB_OWNER_PASSWORD" \
  -v app="$DB_APP_USER"     -v app_pw="$DB_APP_PASSWORD" \
  -v dbname="$TARGET_DB" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN', :'owner')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'owner') \gexec
SELECT format('CREATE ROLE %I LOGIN', :'app')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app') \gexec
ALTER ROLE :"owner" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'owner_pw';
ALTER ROLE :"app"   WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
                         CONNECTION LIMIT 50 PASSWORD :'app_pw';
DROP DATABASE IF EXISTS :"dbname" WITH (FORCE);
CREATE DATABASE :"dbname" OWNER :"owner";
REVOKE ALL ON DATABASE :"dbname" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"dbname" TO :"app";
SQL

echo "==> [superuser] lock down public schema"
"${PSQL[@]}" -U "$PG_SUPERUSER" -d "$TARGET_DB" -c "REVOKE ALL ON SCHEMA public FROM PUBLIC;"

export PGPASSWORD="$DB_OWNER_PASSWORD"
echo "==> [owner] schema.sql"
"${PSQL[@]}" -U "$DB_OWNER_USER" -d "$TARGET_DB" -f "$HERE/schema.sql"
echo "==> [owner] seed-data.sql"
"${PSQL[@]}" -U "$DB_OWNER_USER" -d "$TARGET_DB" -f "$HERE/seed-data.sql"
echo "==> [owner] grants.sql (least privilege for $DB_APP_USER)"
"${PSQL[@]}" -U "$DB_OWNER_USER" -d "$TARGET_DB" -v app_user="$DB_APP_USER" -f "$HERE/grants.sql"
unset PGPASSWORD

echo "==> done: database '$TARGET_DB' ready"

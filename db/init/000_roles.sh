#!/usr/bin/env bash
set -euo pipefail

: "${API_DB_PASSWORD:?API_DB_PASSWORD is required}"

psql \
  --set=ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=api_password="$API_DB_PASSWORD" <<'SQL'
CREATE ROLE vuln_api LOGIN PASSWORD :'api_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
GRANT CONNECT ON DATABASE vulnplatform TO vuln_api;
SQL

#!/bin/sh
# Runs once, when PostgreSQL creates its data directory. The administrator
# account is used only here. `nexus_owner` owns the schema and runs migrations;
# `nexus_app` is what NEXUS connects as, and gets its limited rights from
# `python -m nexus.cli migrate`.
set -eu
: "${NEXUS_DB_OWNER_PASSWORD:?}" "${NEXUS_DB_APP_PASSWORD:?}"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v owner_password="$NEXUS_DB_OWNER_PASSWORD" -v app_password="$NEXUS_DB_APP_PASSWORD" <<'SQL'
CREATE ROLE nexus_owner LOGIN PASSWORD :'owner_password' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE nexus_app LOGIN PASSWORD :'app_password' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE nexus OWNER nexus_owner;
REVOKE ALL ON DATABASE nexus FROM PUBLIC;
GRANT CONNECT ON DATABASE nexus TO nexus_app;
SQL

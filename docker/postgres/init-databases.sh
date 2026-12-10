#!/usr/bin/env bash
set -euo pipefail

# Provision least-privilege roles and isolated databases inside the dev Postgres container:
# - `veil` role owns `veil` (dev) and `veil_test` (integration tests)
# - `nextcloud` role owns `nextcloud` (blind storage backend)
# PUBLIC connect privileges are revoked so neither service can inspect the other's DB.

VEIL_DB_USER="${VEIL_DB_USER:-veil}"
VEIL_DB_PASSWORD="${VEIL_DB_PASSWORD:-veil_dev_db_pass}"
VEIL_DB_NAME="${VEIL_DB_NAME:-veil}"
VEIL_TEST_DB_NAME="${VEIL_TEST_DB_NAME:-veil_test}"

NEXTCLOUD_DB_USER="${NEXTCLOUD_DB_USER:-nextcloud}"
NEXTCLOUD_DB_PASSWORD="${NEXTCLOUD_DB_PASSWORD:-veil_dev_nc_db_pass}"
NEXTCLOUD_DB_NAME="${NEXTCLOUD_DB_NAME:-nextcloud}"

export VEIL_DB_PASSWORD NEXTCLOUD_DB_PASSWORD

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v veil_user="$VEIL_DB_USER" \
  -v veil_db="$VEIL_DB_NAME" \
  -v veil_test_db="$VEIL_TEST_DB_NAME" \
  -v nc_user="$NEXTCLOUD_DB_USER" \
  -v nc_db="$NEXTCLOUD_DB_NAME" <<'EOSQL'
\getenv veil_pass VEIL_DB_PASSWORD
\getenv nc_pass NEXTCLOUD_DB_PASSWORD

SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'veil_user', :'veil_pass')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'veil_user')\gexec

SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'nc_user', :'nc_pass')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'nc_user')\gexec

SELECT format('CREATE DATABASE %I OWNER %I', :'veil_db', :'veil_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'veil_db')\gexec

SELECT format('CREATE DATABASE %I OWNER %I', :'veil_test_db', :'veil_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'veil_test_db')\gexec

SELECT format('CREATE DATABASE %I OWNER %I', :'nc_db', :'nc_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'nc_db')\gexec

SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', :'veil_db')\gexec
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', :'veil_test_db')\gexec
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', :'nc_db')\gexec
EOSQL

echo "Provisioned isolated dev databases: ${VEIL_DB_NAME}, ${VEIL_TEST_DB_NAME}, ${NEXTCLOUD_DB_NAME}"

#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Create the separate PlayOSUniverse account database/user on first init.
set -eu
: "${ACCOUNT_DB_PASSWORD:?ACCOUNT_DB_PASSWORD is required}"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v pw="$ACCOUNT_DB_PASSWORD" <<'EOSQL'
CREATE ROLE playos_account LOGIN PASSWORD :'pw';
CREATE DATABASE playos_account OWNER playos_account;
EOSQL

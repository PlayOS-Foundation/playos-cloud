#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Fresh-volume hook: create databases/roles for optional PlayOS cloud services.
# Any PLAYOS_<SERVICE>_DB_PASSWORD env var produces database/role playos_<service>.
set -eu

for name in $(env | sed -n 's/^PLAYOS_\([A-Z0-9_]*\)_DB_PASSWORD=.*/\1/p' | sort); do
    svc="$(printf '%s' "$name" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')"
    role="playos_${svc}"
    pw="$(printenv "PLAYOS_${name}_DB_PASSWORD" || true)"
    [ -n "$pw" ] || continue
    psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -q \
        -v role="$role" -v db="$role" -v pw="$pw" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'role', :'pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'role') \gexec
SELECT format('ALTER ROLE %I WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', :'role', :'pw') \gexec
SELECT format('CREATE DATABASE %I OWNER %I', :'db', :'role')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'db') \gexec
SELECT format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', :'db') \gexec
SELECT format('GRANT CONNECT, CREATE, TEMP ON DATABASE %I TO %I', :'db', :'role') \gexec
SQL
done

# Keep identity/service databases out of PUBLIC reach on fresh clusters.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -q <<'SQL'
SELECT format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', d)
FROM (VALUES ('keycloak'), ('playos_account')) AS t(d)
WHERE EXISTS (SELECT 1 FROM pg_database WHERE datname = d) \gexec
SQL

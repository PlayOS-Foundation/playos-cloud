#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Create or update a cloud service database/role on an existing identity cluster.
# Usage: init-cloud-db.sh <service>
# Reads PLAYOS_<SERVICE>_DB_PASSWORD from the environment or identity/.env.
# Idempotent; never prints the password.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_env
load_defaults

service="${1:-}"
if [ -z "$service" ]; then
    echo "usage: $0 <service>   (creates database/role playos_<service>)" >&2
    exit 2
fi
case "$service" in
    *[!a-z0-9_]*|'')
        echo "error: service name must match [a-z0-9_]+" >&2
        exit 2
        ;;
esac

db="playos_${service}"
role="$db"
upper="$(printf '%s' "$service" | tr '[:lower:]' '[:upper:]')"
var="PLAYOS_${upper}_DB_PASSWORD"
password="${!var:-}"
if [ -z "$password" ]; then
    echo "error: $var is required (set it in identity/.env or the environment; value not shown)" >&2
    exit 2
fi

compose exec -T postgres psql -U keycloak -d postgres -v ON_ERROR_STOP=1 -q \
    -v role="$role" -v db="$db" -v pw="$password" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'role', :'pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'role') \gexec
SELECT format('ALTER ROLE %I WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', :'role', :'pw') \gexec
SELECT format('CREATE DATABASE %I OWNER %I', :'db', :'role')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'db') \gexec
SELECT format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', :'db') \gexec
SELECT format('GRANT CONNECT, CREATE, TEMP ON DATABASE %I TO %I', :'db', :'role') \gexec
SELECT format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', d)
FROM (VALUES ('keycloak'), ('playos_account')) AS t(d)
WHERE EXISTS (SELECT 1 FROM pg_database WHERE datname = d) \gexec
SQL
echo "cloud db ready: $db"

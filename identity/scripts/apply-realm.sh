#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Render and apply the PlayOS realm template to the local identity stack,
# then inject social IdP secrets from the environment.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

load_env
load_defaults

"$SCRIPT_DIR/render-realm.sh"
mkdir -p "$IDENTITY_DIR/realm/export"
chmod 0777 "$IDENTITY_DIR/realm/export" 2>/dev/null || true

case "$REALM_NAME" in
    ''|*[!a-zA-Z0-9_-]*)
        echo "error: invalid REALM_NAME '$REALM_NAME'" >&2
        exit 1
        ;;
esac

echo "starting PostgreSQL..."
compose up -d postgres
compose up -d --wait postgres

if [ "$(compose exec -T postgres psql -U keycloak -d keycloak -tAc "SELECT 1 FROM realm WHERE name='$REALM_NAME' LIMIT 1" | tr -d '[:space:]')" = "1" ]; then
    if [ "${FORCE_REALM_IMPORT:-0}" != "1" ]; then
        echo "error: realm '$REALM_NAME' already exists." >&2
        echo "Realm import replaces the realm and removes its users, sessions and keys." >&2
        echo "Back up first; re-run with FORCE_REALM_IMPORT=1 to replace it, or use a fresh database." >&2
        exit 1
    fi
    echo "FORCE_REALM_IMPORT=1: existing realm '$REALM_NAME' will be replaced (users/sessions removed)"
fi

# Start Keycloak once on a fresh database so it creates the master realm and
# bootstrap admin. `kc.sh import` (nonserver) initializes the master schema but
# does not create the bootstrap admin; if Keycloak then starts with the master
# realm already present, no admin would be created for apply-secrets.sh.
echo "starting Keycloak to ensure the bootstrap admin exists..."
compose up -d keycloak
wait_for_keycloak_master
admin_token >/dev/null

echo "stopping Keycloak for a consistent realm import..."
compose stop keycloak >/dev/null 2>&1 || true

echo "importing realm '$REALM_NAME'..."
compose --profile tools run --rm --no-deps keycloak-tools \
    import --file /import/$(basename "$IDENTITY_DIR/realm/rendered/playos-realm.json") --override true

echo "starting Keycloak..."
compose up -d keycloak

wait_for_keycloak

"$SCRIPT_DIR/apply-secrets.sh"
echo "realm '$REALM_NAME' applied"

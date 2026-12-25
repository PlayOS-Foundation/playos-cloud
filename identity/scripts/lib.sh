#!/usr/bin/env bash
# Shared helpers for the PlayOS identity stack scripts.
# Never echo secret values.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IDENTITY_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_DIR="$(cd "$IDENTITY_DIR/.." && pwd)"

load_env() {
    local file="${PLAYOS_ENV_FILE:-$IDENTITY_DIR/.env}"
    if [ ! -f "$file" ]; then
        return 0
    fi
    local line key val
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            ''|'#'*) continue ;;
        esac
        key="${line%%=*}"
        val="${line#*=}"
        case "$val" in
            \"*\") val="${val:1:-1}" ;;
            \'*\') val="${val:1:-1}" ;;
        esac
        if [ -z "${!key+x}" ]; then
            export "$key=$val"
        fi
    done < "$file"
}

load_defaults() {
    : "${KEYCLOAK_IMAGE:=$(grep -m1 '^KEYCLOAK_IMAGE=' "$IDENTITY_DIR/versions.lock" | cut -d= -f2)}"
    : "${POSTGRES_IMAGE:=$(grep -m1 '^POSTGRES_IMAGE=' "$IDENTITY_DIR/versions.lock" | cut -d= -f2)}"
    : "${CADDY_IMAGE:=$(grep -m1 '^CADDY_IMAGE=' "$IDENTITY_DIR/versions.lock" | cut -d= -f2)}"
    export KEYCLOAK_IMAGE POSTGRES_IMAGE CADDY_IMAGE

    : "${REALM_NAME:=playos}"
    : "${REALM_DISPLAY_NAME:=PlayOSUniverse}"
    : "${PLAYOS_TENANT:=playos}"
    : "${PLAYOS_WEB_ORIGIN:=http://localhost:3000}"
    : "${KEYCLOAK_BIND:=127.0.0.1}"
    : "${KEYCLOAK_PORT:=8080}"
    : "${PROXY_BIND:=0.0.0.0}"
    : "${PROXY_HTTP_PORT:=80}"
    : "${PROXY_HTTPS_PORT:=443}"
    : "${KC_HOSTNAME:=http://localhost:${KEYCLOAK_PORT}}"
    : "${GOOGLE_CLIENT_ID:=}"
    : "${GOOGLE_CLIENT_SECRET:=}"
    : "${GITHUB_CLIENT_ID:=}"
    : "${GITHUB_CLIENT_SECRET:=}"
    export REALM_NAME REALM_DISPLAY_NAME PLAYOS_TENANT PLAYOS_WEB_ORIGIN
    export KEYCLOAK_BIND KEYCLOAK_PORT KC_HOSTNAME
    export PROXY_BIND PROXY_HTTP_PORT PROXY_HTTPS_PORT
    export GOOGLE_CLIENT_ID GOOGLE_CLIENT_SECRET GITHUB_CLIENT_ID GITHUB_CLIENT_SECRET
}

# Use .env as the compose env file when it exists (scripts sourced env already).
compose() {
    local compose_file="${PLAYOS_IDENTITY_COMPOSE_FILE:-$IDENTITY_DIR/docker-compose.yml}"
    local args=(-f "$compose_file" --env-file "$IDENTITY_DIR/versions.lock")
    if [ -f "${PLAYOS_ENV_FILE:-$IDENTITY_DIR/.env}" ]; then
        args+=(--env-file "${PLAYOS_ENV_FILE:-$IDENTITY_DIR/.env}")
    fi
    docker compose "${args[@]}" "$@"
}

# Probe Keycloak on its internal port while presenting the configured public
# Host header (required when KC_HOSTNAME_STRICT=true and the public hostname
# differs from localhost, e.g. LAN-only mode).
kc_probe() {
    local method="$1" path="$2"
    shift 2
    local scheme="${KC_HOSTNAME%%://*}"
    local host="${KC_HOSTNAME#*://}"
    host="${host%%/*}"
    local -a args=(-sS -H "Host: $host")
    if [ "$scheme" = "https" ]; then
        args+=(-H "X-Forwarded-Proto: https" -H "X-Forwarded-Host: $host")
    fi
    curl "${args[@]}" -X "$method" "$@" "http://localhost:${KEYCLOAK_PORT}${path}"
}

admin_token() {
    local user="${KC_ADMIN_USERNAME:-${KC_BOOTSTRAP_ADMIN_USERNAME:-}}"
    local pass="${KC_ADMIN_PASSWORD:-${KC_BOOTSTRAP_ADMIN_PASSWORD:-}}"
    if [ -z "$user" ] || [ -z "$pass" ]; then
        echo "error: set KC_BOOTSTRAP_ADMIN_USERNAME/KC_BOOTSTRAP_ADMIN_PASSWORD (or KC_ADMIN_USERNAME/KC_ADMIN_PASSWORD)" >&2
        return 1
    fi
    local i token
    for i in $(seq 1 30); do
        token="$(kc_probe POST '/realms/master/protocol/openid-connect/token' --fail --max-time 15 \
            -H 'Content-Type: application/x-www-form-urlencoded' \
            --data-urlencode "username=$user" \
            --data-urlencode "password=$pass" \
            --data-urlencode 'grant_type=password' \
            --data-urlencode 'client_id=admin-cli' 2>/dev/null | jq -er '.access_token' 2>/dev/null || true)"
        if [ -n "$token" ]; then
            printf '%s\n' "$token"
            return 0
        fi
        sleep 1
    done
    echo "error: could not obtain Keycloak admin token (bootstrap admin not ready or wrong credentials)" >&2
    return 1
}

wait_for_keycloak() {
    local path="/realms/${REALM_NAME}/.well-known/openid-configuration"
    local i
    for i in $(seq 1 60); do
        if [ "$(kc_probe GET "$path" -o /dev/null -w '%{http_code}' --max-time 3 || true)" = "200" ]; then
            return 0
        fi
        sleep 2
    done
    echo "error: Keycloak discovery not ready at ${KC_HOSTNAME}${path}" >&2
    return 1
}

# Wait for the master realm only (used on a fresh database before the
# playos realm has been imported, so server startup creates the bootstrap admin).
wait_for_keycloak_master() {
    local path="/realms/master/.well-known/openid-configuration"
    local i
    for i in $(seq 1 60); do
        if [ "$(kc_probe GET "$path" -o /dev/null -w '%{http_code}' --max-time 3 || true)" = "200" ]; then
            return 0
        fi
        sleep 2
    done
    echo "error: Keycloak master discovery not ready at ${KC_HOSTNAME}${path}" >&2
    return 1
}

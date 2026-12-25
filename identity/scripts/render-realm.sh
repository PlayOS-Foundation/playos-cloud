#!/usr/bin/env bash
# Render the committed realm template with environment values.
# Output: realm/rendered/playos-realm.json (never committed, no secrets).
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

load_env
load_defaults

command -v envsubst >/dev/null || { echo "error: envsubst is required" >&2; exit 1; }
command -v jq >/dev/null || { echo "error: jq is required" >&2; exit 1; }

out="${1:-$IDENTITY_DIR/realm/rendered/playos-realm.json}"
template="$IDENTITY_DIR/realm/playos-realm.json"
mkdir -p "$(dirname "$out")"

google_enabled=false
if [ -n "$GOOGLE_CLIENT_ID" ] && [ -n "$GOOGLE_CLIENT_SECRET" ]; then
    google_enabled=true
fi
github_enabled=false
if [ -n "$GITHUB_CLIENT_ID" ] && [ -n "$GITHUB_CLIENT_SECRET" ]; then
    github_enabled=true
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

# Localhost redirects are only kept for local development (or when explicitly
# allowed). Public deployments (Sprint 103) must not expose localhost redirect
# URIs/web origins on the public playos-web client.
allow_localhost=false
case "$PLAYOS_WEB_ORIGIN" in
    http://localhost*|http://127.0.0.1*) allow_localhost=true ;;
esac
if [ "${PLAYOS_ALLOW_LOCALHOST_REDIRECT:-0}" = "1" ]; then
    allow_localhost=true
fi

envsubst '${REALM_NAME} ${REALM_DISPLAY_NAME} ${PLAYOS_TENANT} ${PLAYOS_WEB_ORIGIN} ${GOOGLE_CLIENT_ID} ${GITHUB_CLIENT_ID}' \
    < "$template" > "$tmp"

jq \
    --argjson google_enabled "$google_enabled" \
    --argjson github_enabled "$github_enabled" \
    --argjson allow_localhost "$allow_localhost" \
    '
    (.clients[] | select(.clientId=="playos-web") | .redirectUris) |= unique
    | (.clients[] | select(.clientId=="playos-web") | .webOrigins) |= unique
    | if $allow_localhost then .
      else
        (.clients[] | select(.clientId=="playos-web") | .redirectUris)
          |= map(select(test("^https?://(localhost|127\\.0\\.0\\.1)([:/]|$)") | not))
        | (.clients[] | select(.clientId=="playos-web") | .webOrigins)
          |= map(select(test("^https?://(localhost|127\\.0\\.0\\.1)([:/]|$)") | not))
      end
    | (.identityProviders[] | select(.alias=="google") | .enabled) = $google_enabled
    | (.identityProviders[] | select(.alias=="github") | .enabled) = $github_enabled
    ' "$tmp" > "$out"
jq -e . "$out" >/dev/null
echo "rendered realm '$REALM_NAME' (tenant '$PLAYOS_TENANT', web origin '$PLAYOS_WEB_ORIGIN') -> $out"
